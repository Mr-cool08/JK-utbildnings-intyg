from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cache
from hashlib import sha256
from hmac import compare_digest
import os
from secrets import token_urlsafe
from typing import Any

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError

from config_loader import is_dev_mode
from functions.admin import log_admin_action
from functions.database import (
    admin_accounts_table as accounts,
    admin_recovery_tokens_table as recovery,
    admin_write_guard_table as guard,
    get_engine,
)
from functions.emails.service import normalize_valid_email
from functions.hashing import hash_password, verify_password


RECOVERY_VALIDITY_MINUTES = 30

@dataclass(frozen=True)
class AdminIdentity:
    id: int
    username: str
    display_name: str
    version: int


class AdminConflict(ValueError):
    """Kontot förändrades under tiden som formuläret var öppet."""


def _identity(row: RowMapping) -> AdminIdentity:
    return AdminIdentity(row["id"], row["username"], row["display_name"], row["version"])


def _lock_changes(conn: Connection) -> None:
    # Samma rad låser säkerhetsändringar i PostgreSQL och börjar skrivtransaktionen i SQLite.
    locked = conn.execute(update(guard).where(guard.c.id == 1).values(id=1))
    if locked.rowcount != 1:
        raise RuntimeError("Administratörskontonas skrivlås är inte initialiserat.")


def _digest(token: str) -> str:
    return sha256(token.encode()).hexdigest()


@cache
def _dummy_hash() -> str:
    return hash_password(token_urlsafe())


def _valid_password_length(password: str) -> bool:
    return 14 <= len(password) <= 256


def authenticate(username: str, password: str) -> AdminIdentity | None:
    if not username or len(username.casefold()) > 120 or len(password.encode()) > 1024:
        return None
    key = username.casefold()
    with get_engine().connect() as conn:
        row = conn.execute(select(accounts).where(accounts.c.username_key == key)).mappings().first()
        empty = conn.scalar(select(accounts.c.id).limit(1)) is None if row is None else False

    if empty and not is_dev_mode():
        initial_name = os.getenv("admin_username", "")
        initial_password = os.getenv("admin_password", "")
        if not initial_name or not _valid_password_length(initial_password):
            return None
        if not (
            compare_digest(username.encode(), initial_name.encode())
            and compare_digest(password.encode(), initial_password.encode())
        ):
            return None
        encoded = hash_password(password)
        with get_engine().begin() as conn:
            _lock_changes(conn)
            if conn.scalar(select(accounts.c.id).limit(1)) is not None:
                # Ett annat anrop hann skapa det första kontot.
                return None
            row = conn.execute(insert(accounts).values(
                username=username, username_key=key, display_name=username,
                password_hash=encoded, last_used_at=func.now(),
            ).returning(*accounts.c)).mappings().one()
            log_admin_action(
                username, "aktiverade första administratörskontot", "",
                conn=conn, actor_account_id=row["id"],
                object_type="administratör", object_id=row["id"],
            )
        return _identity(row)

    verified = verify_password(row["password_hash"] if row is not None else _dummy_hash(), password)
    if row is None or not row["active"] or not verified:
        return None
    with get_engine().begin() as conn:
        used = conn.execute(update(accounts).where(
            accounts.c.id == row["id"], accounts.c.version == row["version"],
            accounts.c.active.is_(True),
        ).values(last_used_at=func.now()))
        if used.rowcount != 1:
            return None
    return _identity(row)


def session_identity(account_id: int, version: int) -> AdminIdentity | None:
    with get_engine().connect() as conn:
        row = conn.execute(select(
            accounts.c.id, accounts.c.username, accounts.c.display_name, accounts.c.version,
        ).where(
            accounts.c.id == account_id, accounts.c.version == version, accounts.c.active.is_(True),
        )).mappings().first()
    return _identity(row) if row is not None else None


def _validated_profile(username: str, name: str, email: str) -> dict[str, Any]:
    if (
        not username or len(username.casefold()) > 120 or not username.isprintable()
        or any(char.isspace() for char in username)
    ):
        raise ValueError("Ange ett användarnamn utan blanksteg, högst 120 tecken.")
    if not name or len(name) > 160 or not name.isprintable():
        raise ValueError("Ange ett visningsnamn med högst 160 tecken.")
    if email:
        try:
            email = normalize_valid_email(email)
        except ValueError as exc:
            raise ValueError("Ange en giltig återställningsadress.") from exc
        if len(email) > 254:
            raise ValueError("Återställningsadressen får innehålla högst 254 tecken.")
    return {
        "username": username, "username_key": username.casefold(), "display_name": name,
        "recovery_email": email or None,
    }


def _validated_password(password: str, confirmation: str) -> str:
    if password != confirmation:
        raise ValueError("Lösenorden behöver matcha.")
    if not _valid_password_length(password):
        raise ValueError("Använd mellan 14 och 256 tecken i lösenordet.")
    return hash_password(password)


def create_administrator(
    actor: AdminIdentity, username: str, name: str, email: str, password: str, confirm: str,
) -> int:
    values = _validated_profile(username, name, email)
    values["password_hash"] = _validated_password(password, confirm)
    with get_engine().begin() as conn:
        _lock_changes(conn)
        if session_identity_in_transaction(conn, actor) is None:
            raise AdminConflict("Din administratörssession behöver förnyas.")
        try:
            account_id = conn.execute(insert(accounts).values(**values).returning(accounts.c.id)).scalar_one()
        except IntegrityError as exc:
            raise ValueError("Användarnamnet eller återställningsadressen används redan.") from exc
        log_admin_action(
            actor.display_name, "skapade administratörskonto", "", conn=conn,
            object_type="administratör", object_id=account_id,
        )
    return account_id


def session_identity_in_transaction(conn: Connection, actor: AdminIdentity) -> int | None:
    return conn.scalar(select(accounts.c.id).where(
        accounts.c.id == actor.id, accounts.c.version == actor.version, accounts.c.active.is_(True),
    ))


def update_administrator(
    actor: AdminIdentity, account_id: int, version: int, *, action: str,
    username: str = "", display_name: str = "", email: str = "",
) -> None:
    if action not in {"profil", "aktivera", "inaktivera"}:
        raise ValueError("Välj en tillåten åtgärd.")
    with get_engine().begin() as conn:
        _lock_changes(conn)
        if session_identity_in_transaction(conn, actor) is None:
            raise AdminConflict("Din administratörssession behöver förnyas.")
        target = conn.execute(select(accounts).where(
            accounts.c.id == account_id,
        )).mappings().first()
        if target is None or target["version"] != version:
            raise AdminConflict("Kontot har ändrats. Läs in sidan igen.")
        if action == "profil":
            changes = _validated_profile(username, display_name, email)
            fields = ", ".join(label for key, label in (
                ("username", "användarnamn"), ("display_name", "visningsnamn"),
                ("recovery_email", "återställningsadress"),
            ) if changes[key] != target[key])
            if not fields:
                return
            audit_action = "ändrade administratörsprofil"
        else:
            active = action == "aktivera"
            if active == target["active"]:
                return
            if not active and not conn.scalar(select(accounts.c.id).where(
                accounts.c.active.is_(True), accounts.c.id != account_id,
            ).limit(1)):
                raise ValueError("Minst ett fungerande administratörskonto måste vara aktivt.")
            changes = {"active": active}
            fields = ""
            audit_action = "aktiverade administratör" if active else "inaktiverade administratör"
        try:
            conn.execute(update(accounts).where(accounts.c.id == account_id).values(
                **changes, version=version + 1,
            ))
        except IntegrityError as exc:
            raise ValueError("Användarnamnet eller återställningsadressen används redan.") from exc
        conn.execute(delete(recovery).where(recovery.c.account_id == account_id))
        log_admin_action(
            actor.display_name, audit_action, fields, conn=conn,
            object_type="administratör", object_id=account_id,
        )


def issue_recovery(
    username: str, *, expected_id: int | None = None, expected_version: int | None = None,
) -> tuple[str, str, int] | None:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        _lock_changes(conn)
        account = conn.execute(select(
            accounts.c.id, accounts.c.recovery_email, accounts.c.version,
        ).where(accounts.c.username_key == username.casefold(), accounts.c.active.is_(True))).first()
        if account is None or account.recovery_email is None:
            return None
        if expected_id is not None and (account.id != expected_id or account.version != expected_version):
            return None
        if conn.scalar(select(recovery.c.id).where(
            recovery.c.account_id == account.id,
            recovery.c.created_at > now - timedelta(minutes=5),
        ).limit(1)) is not None:
            return None
        conn.execute(delete(recovery).where(
            (recovery.c.account_id == account.id) | (recovery.c.expires_at <= now),
        ))
        token = token_urlsafe(32)
        conn.execute(insert(recovery).values(
            account_id=account.id, account_version=account.version,
            token_digest=_digest(token),
            expires_at=now + timedelta(minutes=RECOVERY_VALIDITY_MINUTES),
        ))
        return account.recovery_email, token, account.id


def complete_recovery(token: str, password: str, confirm: str) -> bool:
    if len(token) != 43 or not token.isascii():
        return False
    now = datetime.now(timezone.utc)
    with get_engine().connect() as conn:
        pending = conn.scalar(select(recovery.c.id).where(
            recovery.c.token_digest == _digest(token), recovery.c.expires_at > now,
        ))
    if pending is None:
        return False
    encoded = _validated_password(password, confirm)
    with get_engine().begin() as conn:
        _lock_changes(conn)
        reset = conn.execute(select(recovery).where(
            recovery.c.id == pending, recovery.c.token_digest == _digest(token),
            recovery.c.expires_at > datetime.now(timezone.utc),
        )).mappings().first()
        if reset is None:
            return False
        changed = conn.execute(update(accounts).where(
            accounts.c.id == reset["account_id"], accounts.c.version == reset["account_version"],
            accounts.c.active.is_(True),
        ).values(password_hash=encoded, version=accounts.c.version + 1))
        if changed.rowcount != 1:
            return False
        conn.execute(delete(recovery).where(recovery.c.account_id == reset["account_id"]))
        log_admin_action(
            "Lösenordsåterställning", "återställde administratörslösenord", "", conn=conn,
            actor_account_id=reset["account_id"],
            object_type="administratör", object_id=reset["account_id"],
        )
    return True


# Copyright (c) Liam Suorsa and Mika Suorsa
