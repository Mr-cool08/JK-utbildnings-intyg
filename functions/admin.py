# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import nullcontext
import re

from flask import g, has_request_context
from sqlalchemy import func, insert
from sqlalchemy.engine import Connection

from functions.database import admin_audit_log_table, get_engine
from functions.logging import configure_module_logger


logger = configure_module_logger(__name__)


def log_admin_action(
    admin: str,
    action: str,
    details: str,
    *,
    conn: Connection | None = None,
    object_type: str | None = None,
    object_id: int | None = None,
    result: str = "sparad",
    actor_account_id: int | None = None,
    by_owner: bool = False,
) -> int:
    # Självservice ska aldrig tillskrivas en eventuell parallell administratörsinloggning.
    actor = g.get("admin_actor") if has_request_context() else None
    admin_name = actor.display_name if actor else admin or "okänd"
    admin_id = actor_account_id if actor_account_id is not None else actor.id if actor else None
    if by_owner:
        admin_name, admin_id = "Kontoinnehavaren", None
    if object_type is None:
        # Äldre anrop skickar referenser och kontaktuppgifter i fri text.
        match = re.search(r"\b(application_id|pdf_id)=([0-9]{1,9})\b", details)
        if match:
            object_type = "ansökan" if match[1] == "application_id" else "intyg"
            object_id = int(match[2])
        details = ""
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as connection:
        entry = connection.execute(
            insert(admin_audit_log_table).values(
                admin=admin_name,
                action=action,
                details=details.strip()[:1000],
                admin_id=admin_id,
                object_type=object_type,
                object_id=object_id,
                result=result,
                created_at=func.now(),
            )
        )
    if by_owner:
        logger.info("Kontoinnehavaren utförde %s", action)
    else:
        logger.info("Administratör %s utförde %s", admin_id, action)
    return int(entry.inserted_primary_key[0])
