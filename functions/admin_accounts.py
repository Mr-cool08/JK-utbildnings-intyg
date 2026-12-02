from __future__ import annotations

import secrets
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.errors import HeaderParseError
from email.headerregistry import Address

from sqlalchemy import Connection, func, or_, select

from functions.admin import AdminActor as AdminActor
from functions.admin import log_admin_action
from functions.database import admin_accounts_table, admin_audit_log_table, get_engine
from functions.hashing import hash_password, normalize_email
from functions.pdf_storage import pdf_write_transaction
from functions.private_account_lock import _lock_values


MIN_ADMIN_PASSWORD_LENGTH = 12
MAX_ADMIN_PASSWORD_LENGTH = 128
_ADMIN_ACCOUNT_LOCK = 891_124_006


class AdminAccountNotFoundError(ValueError):
    pass


class AdminAccountAccessError(PermissionError):
    pass


class StaleAdminAccountError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class AdminAccount:
    id: int
    username: str
    display_name: str
    email: str | None
    active: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None
    last_activity_at: datetime | None = None

    @property
    def revision(self) -> str:
        return self.updated_at.isoformat(timespec="microseconds")


_LIST_COLUMNS = (
    admin_accounts_table.c.id,
    admin_accounts_table.c.username,
    admin_accounts_table.c.display_name,
    admin_accounts_table.c.email,
    admin_accounts_table.c.active,
    admin_accounts_table.c.created_at,
    admin_accounts_table.c.updated_at,
    admin_accounts_table.c.last_login_at,
)


def normalize_admin_username(username: str) -> str:
    return unicodedata.normalize("NFKC", username).strip().casefold()


def new_admin_session_version() -> str:
    return secrets.token_urlsafe(24)


def validate_admin_password(password: str) -> None:
    if not MIN_ADMIN_PASSWORD_LENGTH <= len(password) <= MAX_ADMIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Lösenordet ska vara mellan {MIN_ADMIN_PASSWORD_LENGTH} och "
            f"{MAX_ADMIN_PASSWORD_LENGTH} tecken."
        )


@contextmanager
def admin_accounts_transaction() -> Iterator[Connection]:
    # SQLite tar ett skrivlås före läsningen som PostgreSQL-låset gör nedan.
    with pdf_write_transaction() as conn:
        _lock_values(conn, _ADMIN_ACCOUNT_LOCK, ("admin_accounts",))
        yield conn


def _find_actor(conn: Connection, account_id: int, session_version: str) -> AdminActor | None:
    table = admin_accounts_table
    row = conn.execute(
        select(table.c.id, table.c.username, table.c.display_name, table.c.session_version).where(
            table.c.id == account_id,
            table.c.active.is_(True),
            table.c.session_version == session_version,
        )
    ).one_or_none()
    return AdminActor(row.id, row.username, row.display_name, row.session_version) if row else None


def get_active_admin(admin_id: int, session_version: str) -> AdminActor | None:
    if admin_id <= 0 or not session_version:
        return None
    with get_engine().connect() as conn:
        return _find_actor(conn, admin_id, session_version)


def _require_current_actor(conn: Connection, actor: AdminActor) -> AdminActor:
    current = _find_actor(conn, actor.id, actor.session_version)
    if current is None:
        raise AdminAccountAccessError("Din administratörssession är inte längre giltig.")
    return current


def _read_account(conn: Connection, account_id: int) -> AdminAccount | None:
    row = conn.execute(
        select(*_LIST_COLUMNS).where(admin_accounts_table.c.id == account_id)
    ).mappings().one_or_none()
    return AdminAccount(**row) if row else None


def get_administrator(account_id: int) -> AdminAccount | None:
    audit = admin_audit_log_table.c
    activity = select(func.max(audit.created_at)).where(
        audit.admin_account_id == account_id,
    ).scalar_subquery()
    with get_engine().connect() as conn:
        row = conn.execute(
            select(*_LIST_COLUMNS, activity.label("last_activity_at")).where(
                admin_accounts_table.c.id == account_id,
            )
        ).mappings().one_or_none()
    return AdminAccount(**row) if row is not None else None


def list_administrators(
    search: str, status: str, page: int, *, page_size: int = 25, sort: str = "username",
) -> tuple[list[AdminAccount], bool]:
    engine = get_engine()
    table = admin_accounts_table
    display_name = func.lower(table.c.display_name)
    name_query = search.lower()
    if engine.dialect.name == "sqlite":
        display_name = func.unicode_casefold(table.c.display_name)
        name_query = search.casefold()
    query = select(*_LIST_COLUMNS)
    if search:
        query = query.where(or_(
            table.c.username_key.contains(normalize_admin_username(search), autoescape=True),
            display_name.contains(name_query, autoescape=True),
            table.c.email.contains(search.lower(), autoescape=True),
        ))
    if status in {"aktiv", "inaktiv"}:
        query = query.where(table.c.active.is_(status == "aktiv"))
    order = {
        "name": display_name,
        "newest": table.c.created_at.desc(),
        "last_login": table.c.last_login_at.desc().nulls_last(),
    }.get(sort, table.c.username_key)
    tie_breaker = table.c.id.desc() if sort in {"newest", "last_login"} else table.c.id.asc()
    query = query.order_by(order, tie_breaker).limit(page_size + 1).offset((page - 1) * page_size)
    with engine.connect() as conn:
        rows = conn.execute(query).mappings().all()
    return [AdminAccount(**row) for row in rows[:page_size]], len(rows) > page_size


def _normalized_profile(username: str, display_name: str) -> tuple[str, str, str]:
    username = username.strip()
    key = normalize_admin_username(username)
    if (
        not key or len(username) > 128 or len(key) > 128
        or any(unicodedata.category(char).startswith("C") for char in username)
    ):
        raise ValueError("Ange ett giltigt användarnamn på högst 128 tecken.")
    name = display_name.strip()
    if not name or len(name) > 160 or any(unicodedata.category(char).startswith("C") for char in name):
        raise ValueError("Ange ett giltigt visningsnamn på högst 160 tecken.")
    return username, key, name


def _normalized_admin_email(email: str) -> str:
    if not email.strip() or len(email.strip()) > 254:
        raise ValueError("Ange en giltig e-postadress på högst 254 tecken.")
    normalized = normalize_email(email)
    try:
        address = Address(addr_spec=normalized)
        domain = address.domain.encode("idna").decode("ascii")
    except (HeaderParseError, ValueError) as exc:
        raise ValueError("Ange en giltig e-postadress.") from exc
    labels = domain.split(".")
    if (
        address.addr_spec != normalized or len(labels) < 2
        or any(not part or part.startswith("-") or part.endswith("-") or not part.replace("-", "").isalnum()
               for part in labels)
    ):
        raise ValueError("Ange en giltig e-postadress.")
    return normalized


def _ensure_unique_profile(
    conn: Connection, username_key: str, email: str | None, *, ignore_account_id: int | None = None,
) -> None:
    table = admin_accounts_table
    collision = table.c.username_key == username_key
    if email is not None:
        collision = collision | (table.c.email == email)
    existing = select(table.c.username_key, table.c.email).where(collision)
    if ignore_account_id is not None:
        existing = existing.where(table.c.id != ignore_account_id)
    rows = conn.execute(existing).all()
    if any(row.username_key == username_key for row in rows):
        raise ValueError("Användarnamnet används redan av ett administratörskonto.")
    if email is not None and any(row.email == email for row in rows):
        raise ValueError("E-postadressen används redan av ett administratörskonto.")


def _require_revision(conn: Connection, account_id: int, expected_revision: str) -> AdminAccount:
    account = _read_account(conn, account_id)
    if account is None:
        raise AdminAccountNotFoundError("Administratörskontot finns inte.")
    if account.revision != expected_revision:
        raise StaleAdminAccountError("Kontot har ändrats. Granska de aktuella uppgifterna och försök igen.")
    return account


def _next_update_time(previous: datetime) -> datetime:
    now = datetime.now(timezone.utc)
    if previous.tzinfo is None:
        previous = previous.replace(tzinfo=timezone.utc)
    return max(now, previous + timedelta(microseconds=1))


def create_administrator(*, username: str, display_name: str, email: str, password: str, actor: AdminActor) -> int:
    username, key, display_name = _normalized_profile(username, display_name)
    email = _normalized_admin_email(email)
    validate_admin_password(password)
    password_hash = hash_password(password)
    with admin_accounts_transaction() as conn:
        current_actor = _require_current_actor(conn, actor)
        _ensure_unique_profile(conn, key, email)
        result = conn.execute(admin_accounts_table.insert().values(
            username=username, username_key=key, display_name=display_name, email=email,
            password_hash=password_hash, session_version=new_admin_session_version(),
        ))
        account_id = int(result.inserted_primary_key[0])
        log_admin_action(
            current_actor.username, "skapade administratörskonto", f"admin_account_id={account_id}",
            conn=conn, actor=current_actor,
        )
    return account_id


def update_administrator(
    account_id: int, *, expected_revision: str, username: str, display_name: str, email: str,
    actor: AdminActor,
) -> bool:
    username, key, display_name = _normalized_profile(username, display_name)
    with admin_accounts_transaction() as conn:
        current_actor = _require_current_actor(conn, actor)
        account = _require_revision(conn, account_id, expected_revision)
        address = None if account.email is None and not email.strip() else _normalized_admin_email(email)
        _ensure_unique_profile(conn, key, address, ignore_account_id=account_id)
        fields = {
            field: value for field, value in (
                ("username", username), ("display_name", display_name), ("email", address),
            ) if getattr(account, field) != value
        }
        if not fields:
            return False
        table = admin_accounts_table
        updates: dict[str, str | datetime | None] = dict(fields)
        if "username" in fields:
            updates["username_key"] = key
        if "email" in fields:
            updates["session_version"] = new_admin_session_version()
        updates["updated_at"] = _next_update_time(account.updated_at)
        conn.execute(table.update().where(table.c.id == account_id).values(**updates))
        log_admin_action(
            current_actor.username, "redigerade administratörskonto", f"admin_account_id={account_id}",
            conn=conn, actor=current_actor,
        )
    return True


def set_administrator_active(
    account_id: int, active: bool, *, expected_revision: str, actor: AdminActor,
) -> bool:
    with admin_accounts_transaction() as conn:
        current_actor = _require_current_actor(conn, actor)
        account = _require_revision(conn, account_id, expected_revision)
        if account.active == active:
            return False
        table = admin_accounts_table
        if not active and conn.scalar(select(func.count()).select_from(table).where(table.c.active.is_(True))) == 1:
            raise ValueError("Det sista aktiva administratörskontot kan inte avaktiveras.")
        conn.execute(table.update().where(table.c.id == account_id).values(
            active=active, session_version=new_admin_session_version(),
            updated_at=_next_update_time(account.updated_at),
        ))
        action = "återaktiverade administratörskonto" if active else "avaktiverade administratörskonto"
        log_admin_action(
            current_actor.username, action, f"admin_account_id={account_id}",
            conn=conn, actor=current_actor,
        )
    return True


# Copyright (c) Liam Suorsa and Mika Suorsa
