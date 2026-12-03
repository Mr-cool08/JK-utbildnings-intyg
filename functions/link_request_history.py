from __future__ import annotations

from typing import Any

from sqlalchemy import Connection

from functions.database import supervisor_link_request_history_table, supervisor_link_requests_table


def close_supervisor_link_requests(
    conn: Connection, *conditions: Any, status: str, actor: str
) -> int:
    table = supervisor_link_requests_table
    requests = conn.execute(table.delete().where(*conditions).returning(
        table.c.id, table.c.supervisor_email, table.c.user_personnummer, table.c.created_at,
    )).all()
    if requests:
        conn.execute(supervisor_link_request_history_table.insert(), [
            {
                "request_id": row.id, "supervisor_email": row.supervisor_email,
                "user_personnummer": row.user_personnummer, "created_at": row.created_at,
                "status": status, "handled_by": actor,
            }
            for row in requests
        ])
    return len(requests)


# Copyright (c) Liam Suorsa and Mika Suorsa
