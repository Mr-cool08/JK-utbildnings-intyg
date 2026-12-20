from __future__ import annotations

import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from time import time
from typing import Any

from flask import url_for
from sqlalchemy import Column, delete, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from functions.database import (
    companies_table,
    company_reminder_preferences_table as company_settings,
    company_reminder_recipients_table as recipients,
    get_engine,
    supervisors_table,
    user_reminder_preferences_table as user_settings,
    users_table,
)
from functions.emails import service as mail
from functions.hashing import email_lookup_values
from functions.supervisors import company_portal_owner, get_company_portal_logins


Owner = tuple[int, str]
_NOT_AVAILABLE = "Kontouppgifterna har ändrats. Ladda om sidan och försök igen."
_INVALID_INVITE = "Inbjudan har gått ut eller är redan använd. Be företaget om en ny inbjudan."
_INVITE_LIFETIME = 24 * 60 * 60
_MAIL_WINDOW = 10 * 60
_MAIL_LIMIT = 10
_STATUS_CHANGES = {
    ("pause", "active"): ("paused", "Mottagaren har pausats."),
    ("resume", "paused"): ("active", "Mottagaren är aktiv."),
}


class ReminderError(ValueError):
    pass


@contextmanager
def _write() -> Iterator[Connection]:
    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            yield conn
    except IntegrityError:
        raise ReminderError(_NOT_AVAILABLE) from None


def _company(conn: Connection, owner: Owner, *, lock: bool = False) -> int:
    scope = company_portal_owner(conn, owner[1])
    if scope is None:
        raise ReminderError("Det finns ingen entydig företagskoppling för inloggningen.")
    company_id, _ = scope
    if lock:
        conn.execute(
            select(companies_table.c.id).where(companies_table.c.id == company_id)
            .with_for_update()
        )
        if company_portal_owner(conn, owner[1]) != scope:
            raise ReminderError(_NOT_AVAILABLE)
    supervisor = supervisors_table.c
    if conn.scalar(select(supervisor.id).where(supervisor.email == owner[1])) != owner[0]:
        raise ReminderError(_NOT_AVAILABLE)
    return company_id


def details(owner: Owner, *, company: bool) -> dict[str, Any]:
    with get_engine().connect() as conn:
        extra = []
        if company:
            company_id = _company(conn, owner)
            table = company_settings
            match = table.c.company_id == company_id
            rows = conn.execute(
                select(recipients.c.id, recipients.c.email, recipients.c.status)
                .where(recipients.c.company_id == company_id)
                .order_by(recipients.c.email)
            )
            extra = list(rows)
        else:
            table = user_settings
            match = table.c.user_id == owner[0]
        prefs = conn.execute(select(table.c.enabled, table.c.months).where(match)).first()
    return {
        "enabled": prefs.enabled if prefs else True,
        "months": prefs.months if prefs else None,
        "recipients": extra,
    }


def _save(conn: Connection, key: Column, account_id: int, **values: int | None) -> None:
    dialect_insert = pg_insert if conn.dialect.name == "postgresql" else sqlite_insert
    stmt = dialect_insert(key.table).values({key: account_id, **values})
    conn.execute(stmt.on_conflict_do_update(index_elements=[key], set_=values))


def save_preferences(
    owner: Owner, *, company: bool, period: str, months: str, enabled: bool,
) -> None:
    count = None
    if period == "custom":
        if not (months.isascii() and months.isdigit() and len(months) <= 2
                and 1 <= int(months) <= 24):
            raise ReminderError("Ange ett heltal mellan 1 och 24 månader.")
        count = int(months)
    elif period != "default":
        raise ReminderError("Välj systemets standard eller ett eget antal månader.")
    with _write() as conn:
        if company:
            company_id = _company(conn, owner, lock=True)
            _save(conn, company_settings.c.company_id, company_id, months=count)
        else:
            person = users_table.c
            found = conn.scalar(
                select(person.id).where(person.id == owner[0], person.personnummer == owner[1])
                .with_for_update()
            )
            if found is None:
                raise ReminderError(_NOT_AVAILABLE)
            _save(conn, user_settings.c.user_id, owner[0], months=count, enabled=enabled)


def _reserve_mail(conn: Connection, company_id: int) -> None:
    # Företagsraden är låst under hela ändringen, även för samtidiga inbjudningar.
    now = int(time())
    prefs = company_settings.c
    row = conn.execute(
        select(prefs.mail_window, prefs.mail_count).where(prefs.company_id == company_id)
    ).first()
    if not row or not row.mail_window or now - row.mail_window >= _MAIL_WINDOW:
        _save(conn, prefs.company_id, company_id, mail_window=now, mail_count=1)
    elif row.mail_count >= _MAIL_LIMIT:
        raise ReminderError("För många mejl har begärts. Försök igen om en stund.")
    else:
        _save(conn, prefs.company_id, company_id, mail_count=row.mail_count + 1)


def _address(value: str) -> str:
    try:
        return mail.single_mailbox(value)
    except ValueError:
        raise ReminderError("Ange en giltig e-postadress.") from None


def _send(address: str, name: str, token: str | None = None) -> str:
    if token:
        title = "Bekräfta påminnelser för företaget"
        url = mail.build_app_url(url_for("account_settings.confirm", token=token))
        success = "Inbjudan har skickats."
        failure = "Inbjudan kunde inte skickas. Välj Skicka igen för att försöka på nytt."
    else:
        title = "Test av påminnelser"
        url = None
        success = "Testmejlet har skickats."
        failure = "Testmejlet kunde inte skickas. Försök igen senare."
    body = mail.render_email(
        "reminder_recipient.html", title, company_name=name, url=url, label="Visa inbjudan",
    )
    try:
        sent = mail.send_email(address, title, body)
    except (RuntimeError, ValueError, OSError):
        sent = False
    if not sent:
        raise ReminderError(failure)
    return success


def _invitation(token: str) -> dict[str, Any]:
    return {
        "status": "pending", "token_hash": sha256(token.encode()).hexdigest(),
        "expires_at": int(time()) + _INVITE_LIFETIME,
    }


def manage_recipients(
    owner: Owner, action: str, *, recipient_id: int | None = None, email: str = "",
) -> str:
    token = None
    with _write() as conn:
        company_id = _company(conn, owner, lock=True)
        if action in ("enable_primary", "disable_primary"):
            _save(
                conn, company_settings.c.company_id, company_id, enabled=action == "enable_primary",
            )
            return "Valet för huvudadressen har sparats."

        match = recipients.c.company_id == company_id
        if action == "invite":
            address = _address(email)
            if owner[1] in email_lookup_values(address):
                raise ReminderError("Adressen är redan företagets huvudadress.")
            if conn.scalar(select(recipients.c.id).where(match, recipients.c.email == address)):
                raise ReminderError("Adressen finns redan i företagets mottagarlista.")
            token = secrets.token_urlsafe(32)
            conn.execute(insert(recipients).values(
                company_id=company_id, email=address, **_invitation(token),
            ))
        elif action == "test_primary":
            login = get_company_portal_logins(conn, (company_id,))[company_id]
            address = _address(login.email)
        else:
            match = match & (recipients.c.id == recipient_id)
            row = conn.execute(
                select(recipients.c.email, recipients.c.status).where(match).with_for_update()
            ).first()
            if row is None:
                raise ReminderError(_NOT_AVAILABLE)
            if action == "remove":
                conn.execute(delete(recipients).where(match))
                return "Mottagaren har tagits bort."
            change = _STATUS_CHANGES.get((action, row.status))
            if change:
                status, message = change
                conn.execute(update(recipients).where(match).values(status=status))
                return message
            if action == "resend" and row.status == "pending":
                token = secrets.token_urlsafe(32)
                conn.execute(update(recipients).where(match).values(**_invitation(token)))
            elif action != "test" or row.status == "pending":
                raise ReminderError("Åtgärden är inte tillgänglig för den här mottagaren.")
            address = row.email
        _reserve_mail(conn, company_id)
        name = conn.execute(
            select(companies_table.c.name).where(companies_table.c.id == company_id)
        ).scalar_one()
    return _send(address, name, token)


def invitation(token: str, *, confirm: bool) -> str:
    if len(token) != 43 or not token.isascii():
        raise ReminderError(_INVALID_INVITE)
    rec = recipients.c
    valid = (
        (rec.token_hash == sha256(token.encode()).hexdigest())
        & (rec.status == "pending") & (rec.expires_at > int(time()))
    )
    with get_engine().begin() as conn:
        if confirm:
            company_id = conn.scalar(
                update(recipients).where(valid)
                .values(status="active", token_hash=None, expires_at=None)
                .returning(rec.company_id)
            )
        else:
            company_id = conn.scalar(select(rec.company_id).where(valid))
        if company_id is None:
            raise ReminderError(_INVALID_INVITE)
        name = conn.scalar(select(companies_table.c.name).where(companies_table.c.id == company_id))
        if not name:
            raise ReminderError(_INVALID_INVITE)
        return name


def merge_primary_address(
    conn: Connection, company_id: int, login_id: int, old_address: str, address: str,
) -> None:
    from functions.reminder_tracking import transfer_primary_deliveries

    transfer_primary_deliveries(conn, company_id, login_id, old_address, address)
    match = (recipients.c.company_id == company_id) & (recipients.c.email == address)
    extra = conn.execute(
        select(recipients.c.status).where(match).with_for_update()
    ).first()
    if not extra:
        return
    if extra.status == "active":
        _save(conn, company_settings.c.company_id, company_id, enabled=True)
    conn.execute(delete(recipients).where(match))


# Copyright (c) Liam Suorsa and Mika Suorsa
