from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import hmac
from threading import Lock
from typing import Literal

from flask import Response, current_app, g, request, session
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from functions.admin_workspace.core import admin_session_unexpired
from functions.database import active_accounts_table, daily_visitors_table, get_engine
from functions.logging import _resolve_timezone


ACTIVITY_MINUTES = 15
_PUBLIC_PAGES = {
    "home", "expiry_reminders_info", "digital_certificates_info",
    "manage_certificates_info", "company_certificates_info", "competence_register_info",
    "staff_training_info", "digital_certificate_storage_info", "share_certificates_info",
    "certificate_gdpr_info", "apply_account", "apply_standardkonto", "apply_foretagskonto",
    "terms_of_service", "pricing", "gdpr_info", "login", "supervisor_login",
    "public_organization_search", "application_submitted",
}


def now() -> datetime:
    return datetime.now(timezone.utc)


def today() -> date:
    zone = _resolve_timezone(current_app.config["APP_TIMEZONE"])
    return now().astimezone(zone).date()


@dataclass
class _StatisticsBatch:
    visitors: int = 0
    accounts: set[str] = field(default_factory=set)
    saved: bool | None = None


_waiting: dict[tuple[Engine, date], _StatisticsBatch] = {}
_waiting_lock = Lock()
_writer = Lock()


def _write_batch(conn: Connection, day: date, batch: _StatisticsBatch) -> None:
    insert = postgresql_insert if conn.dialect.name == "postgresql" else sqlite_insert
    if batch.visitors:
        visits = daily_visitors_table
        statement = insert(visits).values(day=day, visitors=batch.visitors)
        conn.execute(statement.on_conflict_do_update(
            index_elements=[visits.c.day],
            set_={"visitors": visits.c.visitors + batch.visitors},
        ))
    if batch.accounts:
        active = active_accounts_table
        current = now()
        expires = current + timedelta(minutes=ACTIVITY_MINUTES)
        conn.execute(active.delete().where(active.c.expires_at <= current))
        update = insert(active).values([
            {"account_key": key, "expires_at": expires} for key in sorted(batch.accounts)
        ])
        conn.execute(update.on_conflict_do_update(
            index_elements=[active.c.account_key],
            set_={"expires_at": update.excluded.expires_at},
            where=active.c.expires_at < update.excluded.expires_at,
        ))


def _save_statistics(day: date, *, accounts: set[str] | None = None) -> bool:
    # Samla samtidiga anrop medan en skrivning pågår. Inga anslutningar hålls i kön.
    engine = get_engine()
    key = (engine, day)
    with _waiting_lock:
        batch = _waiting.setdefault(key, _StatisticsBatch())
        if accounts is None:
            batch.visitors += 1
        else:
            batch.accounts.update(accounts)

    with _writer:
        if batch.saved is not None:
            return batch.saved
        with _waiting_lock:
            del _waiting[key]
        # Vid fel får ingen dagsmarkering. Nästa sidvisning kan då räknas.
        # En väntare får inte räkna om gruppen när andra redan lämnat den.
        batch.saved = False
        with engine.begin() as conn:
            _write_batch(conn, day, batch)
        batch.saved = True
        return True


def mark_active(kind: Literal["private", "company"], account_id: int) -> None:
    # Bara verifierade konton. Samma konto får samma nyckel i alla webbläsare.
    secret = current_app.secret_key
    if not secret:
        return
    key = secret.encode() if isinstance(secret, str) else secret
    value = f"overview-activity:{kind}:{account_id}".encode()
    g.setdefault("active_accounts", set()).add(hmac.digest(key, value, "sha256").hex())


def record_activity(response: Response) -> Response:
    accounts = g.pop("active_accounts", None)
    if request.method not in {"GET", "POST"} or not 200 <= response.status_code < 400:
        return response
    if not accounts and (
        request.method != "GET"
        or request.endpoint not in _PUBLIC_PAGES
        or response.status_code != 200
        or response.mimetype != "text/html"
        or (session.get("admin_logged_in") and admin_session_unexpired())
    ):
        return response

    # Samma datum för alla webbläsare. Räknaren behöver inget besökar-ID.
    day = today()
    if not accounts and session.get("visit_day") == day.isoformat():
        return response

    try:
        if _save_statistics(day, accounts=accounts) and not accounts:
            session["visit_day"] = day.isoformat()
    except SQLAlchemyError:
        current_app.logger.warning("Kunde inte uppdatera översiktens statistik.")
    return response


# Copyright (c) Liam Suorsa and Mika Suorsa
