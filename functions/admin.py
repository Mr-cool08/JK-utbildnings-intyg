# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, field

from flask import g, has_request_context
from sqlalchemy import func, insert
from sqlalchemy.engine import Connection

from functions.database import admin_audit_log_table, get_engine
from functions.logging import configure_module_logger


logger = configure_module_logger(__name__)


@dataclass(frozen=True, slots=True)
class AdminActor:
    id: int
    username: str
    display_name: str
    session_version: str = field(repr=False)


def log_admin_action(
    admin: str,
    action: str,
    details: str,
    *,
    conn: Connection | None = None,
    actor: AdminActor | None = None,
) -> None:
    # Återställning och etablering av första kontot kan ange en verifierad aktör
    # även när den aktuella webbläsarsessionen hör till ett annat konto.
    if actor is None and has_request_context():
        actor = g.get("admin_actor")
    attribution: dict[str, str | int] = {"admin": admin or "okänd"}
    if actor is not None:
        if not isinstance(actor, AdminActor):
            raise TypeError("Administratörens identitet måste komma från behörighetskontrollen.")
        attribution = {
            "admin": actor.display_name,
            "admin_account_id": actor.id,
            "admin_account_username": actor.username,
        }
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as connection:
        connection.execute(
            insert(admin_audit_log_table).values(
                action=action,
                details=details.strip()[:1000],
                created_at=func.now(),
                **attribution,
            )
        )
    logger.info("En administratör utförde åtgärden %s", action)
