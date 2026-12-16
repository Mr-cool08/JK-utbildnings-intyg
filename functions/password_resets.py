# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import secrets
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy import func, insert, literal, select, update
from sqlalchemy.engine import Connection
from sqlalchemy.sql import ColumnElement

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
from functions.users import verify_certificate


logger = configure_module_logger(__name__)


def _hash_token(token: str) -> str:
    return hash_value(token)


def _issue_private_reset(
    conn: Connection, account_id: int, identity: str, normalized_email: str
) -> str:
    # Kontrollera kontot i själva skrivningen, även i SQLite där FOR UPDATE saknas.
    token = secrets.token_urlsafe(32)
    accounts = users_table.c
    resets = password_resets_table.c
    created_at = func.clock_timestamp() if conn.dialect.name == "postgresql" else func.now()
    source = (
        select(
            accounts.personnummer, literal(normalized_email), literal(_hash_token(token)), created_at
        )
        .where(
            accounts.id == account_id,
            accounts.personnummer == identity,
            accounts.email.in_(email_lookup_values(normalized_email)),
        )
        .with_for_update(of=users_table)
    )
    saved = conn.scalar(
        insert(password_resets_table)
        .from_select(
            (resets.personnummer, resets.email, resets.token_hash, resets.created_at), source
        )
        .returning(resets.id)
    )
    if saved is None:
        raise ValueError("Uppgifterna matchar inget aktivt konto.")
    return token


def _issue_supervisor_reset(conn: Connection, account_matches: ColumnElement[bool]) -> str | None:
    token = secrets.token_urlsafe(32)
    resets = supervisor_password_resets_table.c
    created_at = func.clock_timestamp() if conn.dialect.name == "postgresql" else func.now()
    # Lås kontot före tokenraden på PostgreSQL. SQLite gör urvalet i skrivsatsen.
    source = (
        select(supervisors_table.c.email, literal(_hash_token(token)), created_at)
        .where(account_matches)
        .limit(1)
        .with_for_update(of=supervisors_table)
    )
    saved = conn.scalar(
        insert(supervisor_password_resets_table)
        .from_select((resets.email, resets.token_hash, resets.created_at), source)
        .returning(resets.id)
    )
    return token if saved is not None else None


def create_account_reset_token(
    conn: Connection, account_id: int, email: str, *, company: bool = False
) -> str:
    """Issue a reset for the current address of a known internal account ID."""
    normalized_email, email_hash = email_lookup_values(email)
    if company:
        accounts = supervisors_table.c
        token = _issue_supervisor_reset(
            conn,
            (accounts.id == account_id) & accounts.email.in_((normalized_email, email_hash)),
        )
        if token is None:
            raise ValueError("Uppgifterna matchar inget aktivt konto.")
        return token

    accounts = users_table.c
    row = conn.execute(
        select(accounts.email, accounts.personnummer).where(accounts.id == account_id)
    ).one_or_none()
    if row is None or row.email not in (normalized_email, email_hash):
        raise ValueError("Uppgifterna matchar inget aktivt konto.")
    lock_private_account_writes(conn, row.personnummer)
    return _issue_private_reset(conn, account_id, row.personnummer, normalized_email)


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
            select(users_table.c.id, users_table.c.email)
            .where(users_table.c.personnummer == personnummer_hash)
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

        token = _issue_private_reset(conn, row.id, personnummer_hash, normalized_email)

    logger.info("Skapade återställningstoken för %s", mask_hash(personnummer_hash))
    return token


def create_supervisor_password_reset_token(email: str) -> str:
    # Skapa ett återställningstoken för ett företagskonto.
    email_values = email_lookup_values(email)
    with get_engine().begin() as conn:
        token = _issue_supervisor_reset(conn, supervisors_table.c.email.in_(email_values))
    if token is None:
        logger.warning("Kunde inte skapa återställningstoken för företagskonto: kontot saknas")
        raise ValueError("Angiven e-post matchar inget aktivt företagskonto.")
    logger.info("Skapade återställningstoken för företagskonto")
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
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        personnummer_hash = conn.scalar(
            select(password_resets_table.c.personnummer)
            .where(password_resets_table.c.token_hash == token_hash)
        )
        if not personnummer_hash:
            logger.warning("Okänt återställningstoken användes")
            return False
        lock_private_account_writes(conn, personnummer_hash)
        account = conn.execute(
            select(users_table.c.id, users_table.c.email)
            .where(users_table.c.personnummer == personnummer_hash)
            .with_for_update()
        ).one_or_none()
        if account is None:
            return False
        row = conn.execute(
            select(
                password_resets_table.c.used_at,
                password_resets_table.c.created_at,
                password_resets_table.c.email,
            ).where(
                password_resets_table.c.token_hash == token_hash,
                password_resets_table.c.personnummer == personnummer_hash,
            ).with_for_update()
        ).first()
        if not row:
            logger.warning("Okänt återställningstoken användes")
            return False
        if row.used_at is not None:
            logger.warning("Förbrukat återställningstoken användes igen")
            return False

        # Låsväntan räknas in i länkens giltighetstid.
        now = datetime.now(timezone.utc)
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
        if account.email not in email_values:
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
        changed = conn.execute(
            update(users_table)
            .where(users_table.c.id == account.id, users_table.c.email == account.email)
            .values(password=hash_password(new_password))
        )
        if changed.rowcount != 1:
            conn.rollback()
            return False

    verify_certificate.cache_clear()
    logger.info("Lösenord återställt för privatkonto")
    return True


def supervisor_reset_is_current(
    issued_at: datetime | None, account_created_at: datetime | None, *, now: datetime
) -> bool:
    if issued_at is None or account_created_at is None:
        return False
    issued_at = issued_at.replace(tzinfo=issued_at.tzinfo or timezone.utc)
    account_created_at = account_created_at.replace(
        tzinfo=account_created_at.tzinfo or timezone.utc
    )
    return issued_at >= max(account_created_at, now - timedelta(days=2))


def reset_supervisor_password_with_token(token: str, new_password: str) -> bool:
    """Förbruka återställningen och spara lösenordet i samma transaktion."""
    token_hash = _hash_token(token)
    resets = supervisor_password_resets_table.c
    accounts = supervisors_table.c
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        # Samma låsordning som vid adressbyte och radering: kontot före tokenraden.
        account = conn.execute(
            select(
                accounts.id,
                accounts.email,
                accounts.created_at,
                resets.created_at.label("issued_at"),
            )
            .select_from(supervisors_table)
            .join(supervisor_password_resets_table, resets.email == accounts.email)
            .where(resets.token_hash == token_hash, resets.used_at.is_(None))
            .with_for_update(of=supervisors_table)
        ).one_or_none()
        if account is None or account.issued_at is None or account.created_at is None:
            logger.warning("Ogiltigt återställningstoken för företagskonto användes")
            return False

        now = datetime.now(timezone.utc)
        if not supervisor_reset_is_current(account.issued_at, account.created_at, now=now):
            logger.warning("Inaktuellt återställningstoken för företagskonto användes")
            return False
        claimed = conn.execute(
            update(supervisor_password_resets_table)
            .where(
                resets.token_hash == token_hash,
                resets.email == account.email,
                resets.used_at.is_(None),
            )
            .values(used_at=now)
        )
        if claimed.rowcount != 1:
            return False

        changed = conn.execute(
            update(supervisors_table)
            .where(accounts.id == account.id, accounts.email == account.email)
            .values(password=hash_password(new_password))
        )
        if changed.rowcount != 1:
            conn.rollback()
            return False

    logger.info("Lösenord återställt för företagskonto")
    return True
