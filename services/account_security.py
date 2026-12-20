from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from hmac import compare_digest

from flask import current_app, session
from itsdangerous import HMACAlgorithm
from sqlalchemy import DateTime, Table, func, select, update
from sqlalchemy.engine import Connection, Row

from functions.database import (
    _add_column_if_missing, company_users_table, get_engine, password_resets_table,
    supervisor_password_resets_table, supervisors_table, users_table,
)
from functions.hashing import hash_password, verify_password
from functions.logging import _resolve_timezone
from functions.private_account_lock import lock_private_account_writes
from functions.supervisors import company_portal_owner
from functions.users import verify_certificate
from services import account_email_changes as changes
from services import admin_work_companies as companies
from services import admin_work_people as people


_ACCOUNTS = {"private": users_table, "company": supervisors_table}
_PROOFS = {"private": "private_proof", "company": "supervisor_proof"}
_SESSION_SIGNATURE = HMACAlgorithm(sha256)
_CHECK_WINDOW = timedelta(minutes=15)
_ACCOUNT_ERROR = "Kontot har ändrats. Logga in igen."
Owner = tuple[int, str]


class SecurityError(ValueError):
    pass


def migrate(conn: Connection) -> None:
    timestamp = DateTime(timezone=True).compile(dialect=conn.dialect)
    for table in (users_table, supervisors_table):
        for column in ("last_login_at", "previous_login_at", "password_check_started_at"):
            _add_column_if_missing(conn, table.name, column, timestamp)
        for column in ("session_version", "password_check_failures"):
            _add_column_if_missing(conn, table.name, column, "INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing(
        conn, "account_email_changes", "initiated_by_owner", "BOOLEAN NOT NULL DEFAULT FALSE",
    )


def session_proof(kind: str, account_id: int, password_hash: str, version: int) -> str:
    """Signera sessionen med den lagrade lösenordshashen som versionsmarkör."""
    key = current_app.secret_key
    if not key:
        raise RuntimeError("Sessionsnyckeln saknas.")
    secret = key.encode() if isinstance(key, str) else key
    # Behåll inloggningar från före migreringen tills kontot loggas ut överallt.
    material = f"{kind}-session:{account_id}:{password_hash}"
    if version:
        material += f":{version}"
    return _SESSION_SIGNATURE.get_signature(secret, material.encode()).hex()


def record_login(kind: str, account_id: int, password_hash: str) -> None:
    table = _ACCOUNTS[kind]
    with get_engine().begin() as conn:
        conn.execute(
            update(table)
            .where(table.c.id == account_id, table.c.password == password_hash)
            .values(previous_login_at=table.c.last_login_at, last_login_at=func.now())
        )


def _account_filter(table: Table, owner: Owner):
    reference = table.c.personnummer if table is users_table else table.c.email
    return (table.c.id == owner[0]) & (reference == owner[1])


def _locked_account(conn: Connection, kind: str, owner: Owner) -> Row:
    table = _ACCOUNTS[kind]
    if conn.dialect.name == "sqlite":
        conn.exec_driver_sql("BEGIN IMMEDIATE")
    if kind == "private":
        lock_private_account_writes(conn, owner[1])
    row = conn.execute(
        select(table).where(_account_filter(table, owner)).with_for_update()
    ).one_or_none()
    proof = session.get(_PROOFS[kind])
    if row is None or not isinstance(proof, str) or not compare_digest(
        proof, session_proof(kind, row.id, row.password, row.session_version),
    ):
        raise SecurityError(_ACCOUNT_ERROR)
    return row


def _verify(kind: str, owner: Owner, password: str) -> str:
    table = _ACCOUNTS[kind]
    with get_engine().begin() as conn:
        row = _locked_account(conn, kind, owner)
        now = datetime.now(timezone.utc)
        start = row.password_check_started_at
        failures = row.password_check_failures
        if start is not None and start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if start is None or now - start >= _CHECK_WINDOW:
            start, failures = now, 0
        if failures >= 8:
            raise SecurityError("För många försök. Vänta 15 minuter och försök sedan igen.")
        valid = 0 < len(password) <= 1024 and verify_password(row.password, password)
        conn.execute(
            update(table).where(table.c.id == owner[0])
            .values(
                password_check_started_at=None if valid else start,
                password_check_failures=0 if valid else failures + 1,
            )
        )
    if not valid:
        raise SecurityError("Det nuvarande lösenordet är felaktigt.")
    return row.password


def verify_company_password(owner: Owner, current_password: str) -> None:
    _verify("company", owner, current_password)


def _time_label(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    local = value.astimezone(_resolve_timezone("Europe/Stockholm"))
    return local.strftime("%Y-%m-%d kl. %H.%M")


def details(kind: str, owner: Owner) -> dict[str, str | int | None]:
    table = _ACCOUNTS[kind]
    with get_engine().connect() as conn:
        row = conn.execute(
            select(table.c.email, table.c.last_login_at, table.c.previous_login_at)
            .where(_account_filter(table, owner))
        ).one_or_none()
        if row is None:
            raise SecurityError(_ACCOUNT_ERROR)
        address = row.email
        if kind == "company":
            login = company_portal_owner(conn, owner[1])
            if login:
                address = conn.scalar(select(company_users_table.c.email).where(
                    company_users_table.c.id == login[1],
                    company_users_table.c.company_id == login[0],
                ))
        pending = changes.pending_for_owner(conn, kind, owner)
    return {
        "email": companies._stored_address(address or ""),
        "pending_email": pending["new_email"] if pending is not None else None,
        "pending_email_id": pending["id"] if pending is not None else None,
        "last_login": _time_label(row.last_login_at),
        "previous_login": _time_label(row.previous_login_at),
    }


def _change_password(kind: str, owner: Owner, form: Mapping[str, str]) -> str:
    current = form.get("current_password", "")
    new = form.get("new_password", "")
    if not 8 <= len(new) <= 1024 or new != new.strip():
        raise SecurityError(
            "Välj ett lösenord med 8–1024 tecken utan inledande eller avslutande blanksteg."
        )
    if new != form.get("confirm_password"):
        raise SecurityError("De nya lösenorden stämmer inte överens.")
    if new == current:
        raise SecurityError("Välj ett annat lösenord än ditt nuvarande.")
    _verify(kind, owner, current)
    encoded = hash_password(new)
    table = _ACCOUNTS[kind]
    with get_engine().begin() as conn:
        row = _locked_account(conn, kind, owner)
        conn.execute(update(table).where(table.c.id == row.id).values(password=encoded))
        if kind == "private":
            resets = password_resets_table
            match = resets.c.personnummer == owner[1]
        else:
            resets = supervisor_password_resets_table
            match = resets.c.email == owner[1]
        conn.execute(
            update(resets).where(match, resets.c.used_at.is_(None)).values(used_at=func.now())
        )
        changes.cancel_for_owner(conn, kind, row.id)
    session[_PROOFS[kind]] = session_proof(kind, row.id, encoded, row.session_version)
    if kind == "private":
        verify_certificate.cache_clear()
    return "Lösenordet är ändrat. Övriga enheter har loggats ut."


def _logout_all(kind: str, owner: Owner) -> str:
    table = _ACCOUNTS[kind]
    with get_engine().begin() as conn:
        row = _locked_account(conn, kind, owner)
        conn.execute(
            update(table).where(table.c.id == row.id)
            .values(session_version=table.c.session_version + 1)
        )
    current_app.extensions[f"clear_{kind}_session"]()
    return "Du är utloggad från alla enheter."


def perform(kind: str, owner: Owner, action: str, form: Mapping[str, str]) -> str:
    if action == "change_password":
        return _change_password(kind, owner, form)
    if action == "logout_all":
        return _logout_all(kind, owner)
    try:
        if action == "change_email":
            checked = _verify(kind, owner, form.get("current_password", ""))
            return changes.request_for_owner(kind, owner, form.get("email", ""), checked)
        if action in {"resend_email", "cancel_email"}:
            request_id = form.get("pending_email_id", "")
            if request_id.isascii() and request_id.isdecimal() and len(request_id) <= 10:
                return changes.manage_for_owner(
                    kind, owner, int(request_id), resend=action == "resend_email",
                )
            raise SecurityError("Ladda om sidan och försök igen.")
    except changes.EmailChangeError as exc:
        raise SecurityError(str(exc)) from exc
    except (people.PeopleError, companies.CompanyError):
        raise SecurityError("Adressen kan inte användas. Kontrollera uppgifterna.") from None
    raise SecurityError("Ogiltigt val.")


# Copyright (c) Liam Suorsa and Mika Suorsa
