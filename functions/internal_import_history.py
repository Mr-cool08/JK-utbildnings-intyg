from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from functions.database import certificate_import_errors_table
from functions.pdf_storage import pdf_write_transaction


def record_internal_import_error(operation: str, code: str, status: int, request_id: str) -> None:
    # Spara felkoder och korrelations-ID för godkända interna API-klienter.
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    table = certificate_import_errors_table
    with pdf_write_transaction() as conn:
        make_insert = pg_insert if conn.dialect.name == "postgresql" else sqlite_insert
        statement = make_insert(table).values(
            hour=hour,
            operation=operation,
            code=code,
            status=status,
            count=1,
            last_request_id=request_id,
        )
        conn.execute(
            statement.on_conflict_do_update(
                index_elements=[table.c.hour, table.c.operation, table.c.code],
                set_={"count": table.c.count + 1, "last_request_id": request_id},
            )
        )
        conn.execute(delete(table).where(table.c.hour < hour - timedelta(days=30)))


# Copyright (c) Liam Suorsa and Mika Suorsa
