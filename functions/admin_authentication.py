from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
import os
import secrets

from sqlalchemy import Connection, insert, select

from functions.admin import AdminActor, log_admin_action
from functions.admin_accounts import (
    admin_accounts_transaction,
    new_admin_session_version,
    normalize_admin_username,
)
from functions.database import admin_accounts_table, business_settings_table, get_engine
from functions.hashing import hash_password, verify_password


_BOOTSTRAP_MARKER = "legacy_admin_bootstrapped"


class AdminBootstrapUnavailable(RuntimeError):
    pass


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    return hash_password(secrets.token_urlsafe(32))


def _select_admin_account(conn: Connection, key: str):
    return (
        conn.execute(select(admin_accounts_table).where(admin_accounts_table.c.username_key == key))
        .mappings()
        .one_or_none()
    )


def _actor_from_credentials(account, password: str) -> AdminActor | None:
    candidate = account["password_hash"] if account else _dummy_password_hash()
    verified = verify_password(candidate, password)
    if account is None or not account["active"] or not verified:
        return None
    return AdminActor(
        account["id"], account["username"], account["display_name"], account["session_version"]
    )


def _legacy_migration_available(conn: Connection) -> bool:
    settings = business_settings_table.c
    marker = conn.scalar(select(settings.value).where(settings.name == _BOOTSTRAP_MARKER))
    existing = conn.scalar(select(admin_accounts_table.c.id).limit(1))
    return marker is None and existing is None


def authenticate_admin_account(username: str, password: str) -> AdminActor | None:
    if not username or not password or len(username) > 1024 or len(password) > 4096:
        return None
    key = normalize_admin_username(username)
    with get_engine().connect() as conn:
        account = _select_admin_account(conn, key)
        migrate = account is None and _legacy_migration_available(conn)
        if account is None and not migrate:
            account = _select_admin_account(conn, key)
    if not migrate:
        return _actor_from_credentials(account, password)

    legacy_username = os.getenv("admin_username", "")
    legacy_password = os.getenv("admin_password", "")
    if not legacy_username or not legacy_password:
        raise AdminBootstrapUnavailable
    username_matches = secrets.compare_digest(username.encode(), legacy_username.encode())
    password_matches = secrets.compare_digest(password.encode(), legacy_password.encode())
    if not key or not (username_matches and password_matches):
        return _actor_from_credentials(None, password)

    password_hash = hash_password(password)
    with admin_accounts_transaction() as conn:
        # A concurrent worker may have migrated the legacy account while this request hashed it.
        if not _legacy_migration_available(conn):
            return _actor_from_credentials(_select_admin_account(conn, key), password)
        version = new_admin_session_version()
        result = conn.execute(
            insert(admin_accounts_table).values(
                username=legacy_username,
                username_key=key,
                display_name=legacy_username,
                password_hash=password_hash,
                active=True,
                session_version=version,
            )
        )
        actor = AdminActor(
            int(result.inserted_primary_key[0]), legacy_username, legacy_username, version
        )
        conn.execute(insert(business_settings_table).values(name=_BOOTSTRAP_MARKER, value="ja"))
        log_admin_action(
            actor.display_name,
            "migrerade administratörsinloggning",
            f"administratorskonto={actor.id}",
            actor=actor,
            conn=conn,
        )
        return actor


def record_admin_login(actor: AdminActor) -> AdminActor | None:
    account = admin_accounts_table
    with admin_accounts_transaction() as conn:
        recorded = conn.execute(
            account.update().where(
                account.c.id == actor.id,
                account.c.active.is_(True),
                account.c.session_version == actor.session_version,
            ).values(last_login_at=datetime.now(timezone.utc)).returning(
                account.c.id,
                account.c.username,
                account.c.display_name,
                account.c.session_version,
            )
        ).one_or_none()
        if recorded is None:
            return None
        current = AdminActor(
            recorded.id, recorded.username, recorded.display_name, recorded.session_version,
        )
        log_admin_action(
            current.display_name,
            "loggade in som administratör",
            f"administratorskonto={current.id}",
            actor=current,
            conn=conn,
        )
    return current


# Copyright (c) Liam Suorsa and Mika Suorsa
