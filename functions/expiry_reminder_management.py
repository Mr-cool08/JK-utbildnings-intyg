from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import RowMapping

from functions.admin import log_admin_action
from functions.database import (
    expiry_reminder_deliveries_table,
    expiry_reminder_runs_table,
    expiry_reminder_settings_table,
    get_engine,
)
from functions.hashing import hash_value
from functions.pdf_storage import pdf_read_connection, pdf_write_transaction


_LOCK_ID = 891_124_010
_sqlite_job_lock = Lock()
MAX_REMINDER_MONTHS = 36


@dataclass(frozen=True)
class ReminderSettings:
    months: int
    paused: bool


def get_reminder_override() -> ReminderSettings | None:
    with pdf_read_connection() as conn:
        row = conn.execute(select(expiry_reminder_settings_table)).one_or_none()
    return ReminderSettings(row.months, row.paused) if row is not None else None


def save_reminder_settings(months: int, paused: bool, admin: str) -> None:
    if not 1 <= months <= MAX_REMINDER_MONTHS:
        raise ValueError(f"Välj ett antal månader mellan 1 och {MAX_REMINDER_MONTHS}.")
    table = expiry_reminder_settings_table
    with pdf_write_transaction() as conn:
        make_insert = pg_insert if conn.dialect.name == "postgresql" else sqlite_insert
        values = {"months": months, "paused": paused}
        conn.execute(
            make_insert(table)
            .values(id=1, **values)
            .on_conflict_do_update(
                index_elements=[table.c.id],
                set_=values,
            )
        )
        status = "pausad" if paused else "aktiverad"
        log_admin_action(
            admin,
            "ändrade repetitionspåminnelser",
            f"framförhållning={months} månader, {status}",
            conn=conn,
        )


@contextmanager
def claim_reminder_job() -> Iterator[bool]:
    engine = get_engine()
    if engine.dialect.name == "postgresql":
        # Låset gäller över anslutningens livslängd. Jobbets korta skrivtransaktioner
        # och SMTP-anrop kan därför köras utan en långvarig databastransaktion.
        with engine.connect() as conn:
            acquired = bool(conn.scalar(select(func.pg_try_advisory_lock(_LOCK_ID))))
            conn.commit()
            try:
                yield acquired
            finally:
                if acquired:
                    conn.scalar(select(func.pg_advisory_unlock(_LOCK_ID)))
                    conn.commit()
        return

    acquired = _sqlite_job_lock.acquire(blocking=False)
    try:
        yield acquired
    finally:
        if acquired:
            _sqlite_job_lock.release()


def start_reminder_run(pdf_id: int | None, admin: str | None) -> int:
    table = expiry_reminder_runs_table
    started_at = datetime.now(timezone.utc)
    with pdf_write_transaction() as conn:
        # Om föregående process avslutades mitt i körningen är dess slutstatus okänd.
        conn.execute(update(table).where(table.c.status == "pagar").values(status="avbruten"))
        result = conn.execute(
            table.insert().values(pdf_id=pdf_id, started_at=started_at, status="pagar")
        )
        run_id = int(result.inserted_primary_key[0])
        if admin and pdf_id is not None:
            log_admin_action(
                admin,
                "startade repetitionspåminnelse",
                f"intyg={pdf_id}, körning={run_id}",
                conn=conn,
            )
    return run_id


def finish_reminder_run(
    run_id: int, status: str, *, accepted: int = 0, failed: int = 0, unresolved: int = 0
) -> None:
    table = expiry_reminder_runs_table
    with pdf_write_transaction() as conn:
        conn.execute(
            update(table)
            .where(table.c.id == run_id)
            .values(
                finished_at=datetime.now(timezone.utc),
                status=status,
                accepted=accepted,
                failed=failed,
                unresolved=unresolved,
            )
        )


def last_reminder_run(*, scheduled_only: bool = False) -> RowMapping | None:
    table = expiry_reminder_runs_table
    statement = select(table).order_by(table.c.started_at.desc(), table.c.id.desc()).limit(1)
    if scheduled_only:
        statement = statement.where(table.c.pdf_id.is_(None))
    with pdf_read_connection() as conn:
        return conn.execute(statement).mappings().one_or_none()


def delivery_reference(recipient_type: str, address: str) -> str:
    return hash_value(f"{recipient_type}:{address}")


def recent_reminder_deliveries(
    pdf_ids: Sequence[int], period: str, since: datetime
) -> set[tuple[int, str]]:
    table = expiry_reminder_deliveries_table
    delivered = set()
    with pdf_read_connection() as conn:
        for start in range(0, len(pdf_ids), 500):
            statement = select(table.c.pdf_id, table.c.recipient).where(
                table.c.pdf_id.in_(pdf_ids[start : start + 500]),
                or_(table.c.period == period, table.c.accepted_at > since),
            )
            delivered.update((row.pdf_id, row.recipient) for row in conn.execute(statement))
    return delivered


def remember_reminder_deliveries(
    pdf_ids: Sequence[int], period: str, reference: str, sent_at: datetime
) -> None:
    table = expiry_reminder_deliveries_table
    with pdf_write_transaction() as conn:
        make_insert = pg_insert if conn.dialect.name == "postgresql" else sqlite_insert
        conn.execute(
            make_insert(table).on_conflict_do_nothing(),
            [
                {"pdf_id": pdf_id, "period": period, "recipient": reference, "accepted_at": sent_at}
                for pdf_id in pdf_ids
            ],
        )
        conn.execute(delete(table).where(table.c.accepted_at < sent_at - timedelta(days=366)))


# Copyright (c) Liam Suorsa and Mika Suorsa
