from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest, digest
from secrets import token_urlsafe
from time import time
from typing import Any

from flask import current_app, url_for
from sqlalchemy import (
    BigInteger, Boolean, Column, Integer, MetaData, String, Table, UniqueConstraint,
    delete, false, insert, null,
    or_, select, update,
)
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.database import get_engine, pending_supervisors_table, supervisors_table
from functions.emails import service as mail
from functions.hashing import email_lookup_values, verify_password
from functions.supervisors import company_portal_owner
from services import admin_work_companies as companies
from services import admin_work_legacy_company_logins as legacy
from services import admin_work_people as people


_LIFETIME = 24 * 60 * 60
_MAX_PASSWORD_ATTEMPTS = 8
_CHANGES = Table(
    "account_email_changes",
    MetaData(),
    Column("id", Integer, primary_key=True),
    Column("kind", String(24), nullable=False),
    Column("company_id", Integer, nullable=False),
    Column("account_id", Integer, nullable=False),
    Column("owner_id", Integer, index=True),
    Column("pending_supervisor_id", Integer, index=True),
    Column("binding", String(64), nullable=False),
    Column("new_email", String(254), nullable=False),
    Column("old_token", String(64), unique=True),
    Column("new_token", String(64), unique=True),
    Column("owner_approved", Integer, nullable=False),
    Column("new_confirmed", Integer, nullable=False),
    Column("attempts", Integer, nullable=False),
    Column("expires_at", BigInteger, nullable=False, index=True),
    Column("actor_id", Integer, nullable=False),
    Column("initiated_by_owner", Boolean, nullable=False, server_default=false()),
    UniqueConstraint("kind", "company_id", "account_id"),
    sqlite_autoincrement=True,
)
_INVALID_LINK = "Begäran är inte längre giltig. Starta ett nytt e-postbyte."
Owner = tuple[int, str]


class EmailChangeError(ValueError):
    def __init__(self, message: str, *, status: int = 409, field: str | None = None):
        super().__init__(message)
        self.status = status
        self.field = field


@dataclass(frozen=True)
class Account:
    current_email: str
    name: str
    revision: str
    binding: str
    owner_id: int | None
    owner_reference: str
    password_hash: str | None
    private_row: RowMapping | None = None
    pending_supervisor_id: int | None = None


def migrate(conn: Connection) -> None:
    _CHANGES.create(conn, checkfirst=True)


@contextmanager
def _write() -> Iterator[Connection]:
    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            yield conn
    except IntegrityError:
        raise EmailChangeError("Kontouppgifterna har ändrats. Försök igen.") from None


def _hash(token: str) -> str:
    return sha256(token.encode()).hexdigest()


def _binding(*values: object) -> str:
    secret = current_app.secret_key
    if not secret:
        raise RuntimeError("Applikationen saknar sessionsnyckel.")
    key = secret.encode() if isinstance(secret, str) else secret
    return digest(key, repr(("email-change/v1", *values)).encode(), "sha256").hex()


def _account(
    conn: Connection, kind: str, account_id: int, company_id: int, address: str,
    version: str | None = None, *, lock: bool = True,
) -> Account:
    if kind in {"active", "pending"}:
        if lock:
            row = people._writable_account(conn, kind, account_id, version, for_deletion=True)
        else:
            found = people._account(conn, kind, account_id, for_deletion=True)
            if found is None or people._account_conflict(conn, found):
                raise EmailChangeError(_INVALID_LINK, status=410)
            row = found
        generation = row["deletion_generation"]
        return Account(
            row["email"], row["name"], people._version(row),
            _binding(kind, account_id, row["identity"], row["email"], generation),
            account_id if kind == "active" else None, row["identity"],
            generation if kind == "active" else None, row,
        )

    if kind == "company":
        if lock:
            companies._lock_companies(conn, company_id)
        login = companies._login_row(conn, company_id, account_id)
        revision = companies._version(login, *companies._LOGIN_VERSION_FIELDS)
        if version is not None:
            companies._check_version(login, version, *companies._LOGIN_VERSION_FIELDS)
        if login.email == email_lookup_values(address)[1]:
            active, pending = companies._one_account(
                conn, login.id, companies._email_reference_values(address), lock=lock,
            )
        else:
            _, active, pending = companies._confirmed_login_email(conn, login, lock=lock)
        credential = next(iter((active or pending).values()))
        state = "active" if active else "pending"
        current_email, name = login.email, login.name
    else:
        state = kind.removeprefix("legacy_")
        credential, _, detail = legacy._writable_login(
            conn, state, account_id, version, allow_legacy_membership=True, lock=lock,
        )
        revision = detail["version"]
        current_email, name = credential.email, credential.name

    table = supervisors_table if state == "active" else pending_supervisors_table
    source = table.c.password if state == "active" else table.c.activation_token
    generation = conn.scalar(select(source).where(table.c.id == credential.id))
    return Account(
        current_email, name, revision,
        _binding(kind, company_id, account_id, current_email, state, credential.id,
                 credential.email, credential.created_at, generation),
        credential.id if state == "active" else None, credential.email,
        generation if state == "active" else None,
        pending_supervisor_id=credential.id if state == "pending" else None,
    )


def cancel(conn: Connection, *, kind: str, account_id: int, company_id: int = 0) -> None:
    conn.execute(delete(_CHANGES).where(
        _CHANGES.c.kind == kind,
        _CHANGES.c.account_id == account_id,
        _CHANGES.c.company_id == company_id,
    ))


def cancel_pending_supervisor(conn: Connection, pending_id: int) -> None:
    conn.execute(delete(_CHANGES).where(_CHANGES.c.pending_supervisor_id == pending_id))


def _send(address: str, token: str, *, owner: bool, self_service: bool = False) -> bool:
    title = "Godkänn e-postbyte" if owner else "Bekräfta ny e-postadress"
    if self_service and owner:
        title = "E-postbyte begärt för ditt konto"
    url = mail.build_app_url(url_for("email_changes.confirm_link", token=token)) if token else None
    body = mail.render_email(
        "account_email_change.html", title, url=url, label=title, self_service=self_service,
    )
    try:
        return mail.send_email(address, title, body)
    except (mail.EmailDeliveryError, OSError, RuntimeError, ValueError):
        return False


def request_for_owner(kind: str, owner: Owner, address: str, checked_password_hash: str) -> str:
    company_id, account_id = 0, owner[0]
    if kind == "company":
        with get_engine().connect() as conn:
            login = company_portal_owner(conn, owner[1])
        if not login:
            raise EmailChangeError("Företagets inloggning kunde inte bekräftas.")
        company_id, account_id = login
    return request_change(
        "company" if kind == "company" else "active", account_id, address,
        actor=owner[0], version=None, company_id=company_id,
        verified_owner=(owner[1], checked_password_hash),
    )


def request_change(
    kind: str, account_id: int, address: str, *, actor: int, version: str | None,
    company_id: int = 0, verified_owner: tuple[str, str] | None = None,
) -> str:
    self_service = verified_owner is not None
    try:
        validate = mail.single_mailbox if self_service else people._normalized_contact_email
        address = validate(address)
    except ValueError:
        raise EmailChangeError("Ange en giltig e-postadress.", status=400, field="email") from None
    with _write() as conn:
        account = _account(conn, kind, account_id, company_id, address, version)
        if verified_owner is not None and (
            actor != account.owner_id
            or verified_owner != (account.owner_reference, account.password_hash)
            or kind == "company" and company_portal_owner(
                conn, account.owner_reference,
            ) != (company_id, account_id)
        ):
            raise EmailChangeError("Kontot har ändrats. Logga in igen.")
        old_address = companies._stored_address(account.current_email)
        if account.current_email == address:
            return "Kontot använder redan den angivna adressen."
        _, address_hash = email_lookup_values(address)
        stored_reference = account.current_email
        if kind.startswith("legacy_"):
            stored_reference = stored_reference.strip().lower()
        matching_reference = stored_reference == address_hash
        same_mailbox = old_address == address or matching_reference
        needs_legacy_confirmation = kind.startswith("legacy_") or (
            kind == "company" and old_address is None
        )
        if needs_legacy_confirmation and not same_mailbox:
            raise EmailChangeError(
                "Komplettera den äldre e-postadressen först. Adressen måste matcha referensen.",
                field="email",
            )
        if matching_reference:
            old_address = address
        if old_address is None and account.owner_id is None:
            raise EmailChangeError(
                "Kontot behöver aktiveras med sin befintliga adress innan adressen kan bytas.",
                field="email",
            )
        if account.private_row is not None:
            identity = account.private_row["identity"]
            if people._other_account_with_email(conn, email_lookup_values(address), identity):
                people._raise_contact_conflict("email_in_use")
            if old_address and people._other_account_with_email(
                conn, email_lookup_values(old_address), identity,
            ):
                raise EmailChangeError("Den sparade adressen används även av ett annat konto.")

        old_token = token_urlsafe(32) if old_address and not self_service else None
        new_token = token_urlsafe(32)
        cancel(conn, kind=kind, account_id=account_id, company_id=company_id)
        now = int(time())
        conn.execute(delete(_CHANGES).where(_CHANGES.c.expires_at <= now))
        conn.execute(insert(_CHANGES).values(
            kind=kind, company_id=company_id, account_id=account_id,
            owner_id=account.owner_id, binding=account.binding, new_email=address,
            pending_supervisor_id=account.pending_supervisor_id,
            old_token=_hash(old_token) if old_token else None, new_token=_hash(new_token),
            owner_approved=int(self_service), new_confirmed=0, attempts=0,
            expires_at=now + _LIFETIME, actor_id=actor, initiated_by_owner=self_service,
        ))
        log_admin_action(
            str(actor), "Begärde e-postbyte", "Ändringen väntar på bekräftelse.",
            conn=conn, object_type="company" if company_id else "kontoepost",
            object_id=company_id or account_id, actor_account_id=actor, by_owner=self_service,
        )
    if self_service:
        sent = _send(address, new_token, owner=False, self_service=True)
        informed = not old_address or _send(old_address, "", owner=True, self_service=True)
        if not sent:
            raise EmailChangeError(
                "Bekräftelsemejlet kunde inte skickas. Använd Skicka igen för att försöka på nytt."
            )
        if not informed:
            return "Bekräftelselänken skickades. Den gamla adressen kunde inte meddelas."
        return "Bekräfta den nya e-postadressen via länken i mejlet inom 24 timmar."
    new_sent = _send(address, new_token, owner=False)
    old_sent = not (old_address and old_token) or _send(old_address, old_token, owner=True)
    if not new_sent or not old_sent:
        return "E-postbytet väntar på bekräftelse. Minst ett mejl kunde inte skickas."
    return "E-postbytet väntar på kontoinnehavarens godkännande och bekräftelse av den nya adressen."


def _owner_filter(kind: str, owner_id: int):
    kinds = ("company", "legacy_active") if kind == "company" else ("active",)
    return _CHANGES.c.kind.in_(kinds) & (_CHANGES.c.owner_id == owner_id)


def cancel_for_owner(conn: Connection, kind: str, owner_id: int) -> None:
    conn.execute(delete(_CHANGES).where(_owner_filter(kind, owner_id)))


def pending_for_owner(conn: Connection, kind: str, owner: Owner) -> RowMapping | None:
    rows = conn.execute(select(_CHANGES).where(
        _owner_filter(kind, owner[0]), _CHANGES.c.initiated_by_owner.is_(True),
        _CHANGES.c.expires_at > int(time()),
    )).mappings()
    for row in rows:
        try:
            account = _checked_account(conn, row, lock=False)
        except EmailChangeError:
            continue
        if (account.owner_id, account.owner_reference) == owner:
            return row
    return None


def manage_for_owner(kind: str, owner: Owner, request_id: int, *, resend: bool) -> str:
    with _write() as conn:
        row = pending_for_owner(conn, kind, owner)
        if row is None or row["id"] != request_id:
            raise EmailChangeError(_INVALID_LINK)
        match = (
            (_CHANGES.c.id == request_id)
            & (_CHANGES.c.new_token == row["new_token"])
            & (_CHANGES.c.expires_at > int(time()))
        )
        if not resend:
            if conn.execute(delete(_CHANGES).where(match)).rowcount != 1:
                raise EmailChangeError(_INVALID_LINK)
            return "E-postbytet har avbrutits."
        if row["attempts"] >= 5:
            raise EmailChangeError("För många utskick. Starta ett nytt e-postbyte senare.")
        token = token_urlsafe(32)
        result = conn.execute(
            update(_CHANGES).where(match)
            .values(new_token=_hash(token), attempts=row["attempts"] + 1,
                    expires_at=int(time()) + _LIFETIME)
        )
        if result.rowcount != 1:
            raise EmailChangeError(_INVALID_LINK)
    if not _send(row["new_email"], token, owner=False, self_service=True):
        raise EmailChangeError("Bekräftelsemejlet kunde inte skickas. Försök igen senare.")
    return "En ny bekräftelselänk har skickats. Den gamla länken gäller inte längre."


def _token_query(token: str):
    if len(token) != 43 or not token.isascii():
        raise EmailChangeError(_INVALID_LINK, status=410)
    key = _hash(token)
    return select(_CHANGES).where(
        or_(_CHANGES.c.old_token == key, _CHANGES.c.new_token == key),
        _CHANGES.c.expires_at > int(time()),
    )


def _find_token(conn: Connection, token: str, *, lock: bool = False) -> RowMapping:
    query = _token_query(token)
    row = conn.execute(query.with_for_update() if lock else query).mappings().one_or_none()
    if row is None:
        raise EmailChangeError(_INVALID_LINK, status=410)
    return row


def link_request(token: str) -> tuple[str, bool]:
    with get_engine().connect() as conn:
        row = _find_token(conn, token)
        _checked_account(conn, row, lock=False)
        return row["new_email"], row["old_token"] == _hash(token)


def _checked_account(conn: Connection, row: RowMapping, *, lock: bool = True) -> Account:
    try:
        account = _account(
            conn, row["kind"], row["account_id"], row["company_id"], row["new_email"], lock=lock,
        )
    except (people.PeopleError, companies.CompanyError):
        raise EmailChangeError(_INVALID_LINK, status=410) from None
    if not compare_digest(account.binding, row["binding"]):
        raise EmailChangeError(_INVALID_LINK, status=410)
    if row["initiated_by_owner"] and row["kind"] == "company":
        portal = company_portal_owner(conn, account.owner_reference)
        if portal != (row["company_id"], row["account_id"]):
            raise EmailChangeError(_INVALID_LINK, status=410)
    return account


def _apply_change(conn: Connection, row: RowMapping, account: Account) -> None:
    actor = None if row["initiated_by_owner"] else row["actor_id"]
    if account.private_row is not None:
        people.apply_verified_email_change(
            conn, account.private_row, row["new_email"], admin=actor,
        )
        return
    data = {"name": account.name, "email": row["new_email"]}
    if row["kind"] == "company":
        companies.update_login(
            row["company_id"], row["account_id"], data,
            actor=actor, version=account.revision, conn=conn,
        )
        return
    legacy.update_login(
        row["kind"].removeprefix("legacy_"), row["account_id"], data,
        actor=row["actor_id"], version=account.revision, conn=conn,
    )


def _confirm(conn: Connection, row: RowMapping, account: Account, *, owner: bool) -> bool:
    complete = row["new_confirmed"] if owner else row["owner_approved"]
    match = _CHANGES.c.id == row["id"]
    if complete:
        try:
            _apply_change(conn, row, account)
        except (people.PeopleError, companies.CompanyError):
            raise EmailChangeError(
                "E-postadressen kunde inte ändras. Be administratören kontrollera uppgifterna."
            ) from None
        conn.execute(delete(_CHANGES).where(match))
        return True
    token_column, confirmation_column = (
        (_CHANGES.c.old_token, _CHANGES.c.owner_approved)
        if owner else (_CHANGES.c.new_token, _CHANGES.c.new_confirmed)
    )
    conn.execute(
        update(_CHANGES).where(match).values({token_column: null(), confirmation_column: 1})
    )
    return False


def confirm_link(token: str) -> bool:
    with _write() as conn:
        initial = _find_token(conn, token)
        account = _checked_account(conn, initial)
        row = _find_token(conn, token, lock=True)
        if row["id"] != initial["id"]:
            raise EmailChangeError(_INVALID_LINK, status=410)
        return _confirm(conn, row, account, owner=row["old_token"] == _hash(token))


def _owner_matches(kind: str, account: Account, private: Owner | None, company: Owner | None) -> bool:
    identity = private if kind == "active" else company
    return identity is not None and (account.owner_id, account.owner_reference) == identity


def _owner_query(private: Owner | None, company: Owner | None):
    conditions = []
    if private is not None:
        conditions.append(_owner_filter("private", private[0]))
    if company is not None:
        conditions.append(_owner_filter("company", company[0]))
    return select(_CHANGES).where(
        or_(*conditions) if conditions else False,
        _CHANGES.c.owner_approved == 0, _CHANGES.c.expires_at > int(time()),
    )


def owner_requests(private: Owner | None, company: Owner | None) -> list[dict[str, Any]]:
    result = []
    with get_engine().connect() as conn:
        rows = conn.execute(_owner_query(private, company)).mappings().all()
        for row in rows:
            try:
                account = _checked_account(conn, row, lock=False)
            except EmailChangeError:
                continue
            if _owner_matches(row["kind"], account, private, company):
                result.append({"id": row["id"], "email": row["new_email"], "name": account.name})
    return result


def confirm_owner(
    request_id: int, password: str, *, private: Owner | None, company: Owner | None,
) -> bool | None:
    query = _owner_query(private, company).where(_CHANGES.c.id == request_id)
    with _write() as conn:
        initial = conn.execute(query).mappings().one_or_none()
        if initial is None:
            raise EmailChangeError(_INVALID_LINK, status=410)
        account = _checked_account(conn, initial)
        row = conn.execute(query.with_for_update()).mappings().one_or_none()
        if row is None or not _owner_matches(row["kind"], account, private, company):
            raise EmailChangeError(_INVALID_LINK, status=410)
        if row["attempts"] >= _MAX_PASSWORD_ATTEMPTS:
            raise EmailChangeError(
                "För många försök. Använd länken till den befintliga adressen eller be om en ny begäran.",
                status=429,
            )
        valid_password = 0 < len(password) <= 1024 and verify_password(
            account.password_hash or "", password,
        )
        if not valid_password:
            conn.execute(
                update(_CHANGES).where(_CHANGES.c.id == request_id)
                .values(attempts=row["attempts"] + 1)
            )
            return None
        return _confirm(conn, row, account, owner=True)


# Copyright (c) Liam Suorsa and Mika Suorsa
