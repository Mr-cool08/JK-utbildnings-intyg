# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import nullcontext

from sqlalchemy import func, insert
from sqlalchemy.engine import Connection

from functions.database import admin_audit_log_table, get_engine
from functions.logging import configure_module_logger


logger = configure_module_logger(__name__)


def log_admin_action(
    admin: str, action: str, details: str, *, conn: Connection | None = None
) -> None:
    # Spara en revisionspost för administratörsåtgärder.
    admin_name = admin or "okänd"
    trimmed_details = details.strip()
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as connection:
        connection.execute(
            insert(admin_audit_log_table).values(
                admin=admin_name,
                action=action,
                details=trimmed_details[:1000],
                created_at=func.now(),
            )
        )
    logger.info("Admin %s utförde %s: %s", admin_name, action, trimmed_details)
