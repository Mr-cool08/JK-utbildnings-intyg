"""Durable reminder run history and per-certificate delivery reservations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import JSON, CheckConstraint, Column, DateTime, Index, Integer, String, Table
from sqlalchemy import insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, RowMapping

from functions.database import get_engine, metadata, user_pdfs_table
from functions.hashing import _is_valid_hash, email_lookup_values, hash_value


MAX_DELIVERY_ATTEMPTS = 3

reminder_settings_table = Table(
    "certificate_expiry_reminder_settings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=False),
    Column("reminder_months", Integer, nullable=False),
    CheckConstraint("id = 1"),
    CheckConstraint("reminder_months > 0"),
)

reminder_runs_table = Table(
    "certificate_expiry_reminder_runs",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("started_at", DateTime(timezone=True), nullable=False),
    Column("finished_at", DateTime(timezone=True)),
    Column("source", String(12), nullable=False),
    Column("actor_id", Integer),
    Column("status", String(20), nullable=False),
    Column("result", JSON),
)

legacy_reminder_deliveries_table = Table(
    "certificate_expiry_reminder_deliveries",
    metadata,
    Column("period", String(7), primary_key=True),
    Column("pdf_id", Integer, primary_key=True),
    Column("recipient_type", String(12), primary_key=True),
    Column("recipient_id", Integer, primary_key=True),
    Column("attempts", Integer, nullable=False),
    Column("status", String(20), nullable=False),
    Column("changed_at", DateTime(timezone=True), nullable=False),
    Column("run_id", Integer, nullable=False),
    Index("ix_expiry_reminder_deliveries_pdf_id", "pdf_id"),
    Index("ix_expiry_reminder_deliveries_run_id", "run_id"),
)


reminder_deliveries_table = Table(
    "certificate_expiry_reminder_document_deliveries",
    metadata,
    Column("period", String(7), primary_key=True),
    Column("certificate_key", String(32), primary_key=True),
    Column("pdf_id", Integer, nullable=False),
    Column("recipient_type", String(12), primary_key=True),
    Column("recipient_id", Integer, primary_key=True),
    Column("contact_key", String(64)),
    Column("attempts", Integer, nullable=False),
    Column("status", String(20), nullable=False),
    Column("changed_at", DateTime(timezone=True), nullable=False),
    Column("run_id", Integer, nullable=False),
    Index("ix_expiry_reminder_document_deliveries_key", "certificate_key"),
    Index("ix_expiry_reminder_document_deliveries_run", "run_id"),
)

reminder_contact_index = Index(
    "uq_expiry_reminder_document_contact",
    reminder_deliveries_table.c.contact_key,
    reminder_deliveries_table.c.period,
    reminder_deliveries_table.c.certificate_key,
    unique=True,
)


@dataclass(frozen=True)
class DeliveryState:
    status: str
    attempts: int


DeliveryStates = dict[tuple[str, str, int | str], DeliveryState]


def extra_contact_key(company_id: int, email: str) -> str:
    reference = email.strip().lower()
    if not _is_valid_hash(reference):
        reference = email_lookup_values(reference)[1]
    return hash_value(f"reminder-extra:{company_id}:{reference}")


def save_reminder_months(conn: Connection, months: int) -> None:
    dialect_insert = postgresql_insert if conn.dialect.name == "postgresql" else sqlite_insert
    settings = dialect_insert(reminder_settings_table).values(id=1, reminder_months=months)
    conn.execute(settings.on_conflict_do_update(
        index_elements=[reminder_settings_table.c.id], set_={"reminder_months": months},
    ))


def transfer_primary_deliveries(
    conn: Connection, company_id: int, login_id: int, old_address: str, new_address: str,
) -> None:
    """Låt leveranshistoriken följa adressen när företagets huvudadress byts."""
    previous = extra_contact_key(company_id, old_address)
    current = extra_contact_key(company_id, new_address)
    if previous == current:
        return
    deliveries = reminder_deliveries_table
    fields = deliveries.c
    primary = (fields.recipient_type == "supervisor") & (fields.recipient_id == login_id)
    # Äldre kvitton identifierar bara portalinloggningen. Spara vilken adress som lämnar den.
    conn.execute(update(deliveries).where(primary, fields.contact_key.is_(None)).values(
        contact_key=previous,
    ))
    # Byt plats på två kvitton utan att tillfälligt ge dem samma primärnyckel.
    incoming = deliveries.alias().c
    extra_id = select(incoming.recipient_id).where(
        incoming.contact_key == current, incoming.recipient_type == "extra",
        incoming.period == fields.period, incoming.certificate_key == fields.certificate_key,
    )
    conn.execute(update(deliveries).where(primary, extra_id.exists()).values(
        recipient_type="switching", recipient_id=extra_id.scalar_subquery(),
    ))
    conn.execute(update(deliveries).where(
        fields.contact_key == current, fields.recipient_type == "extra",
    ).values(recipient_type="supervisor", recipient_id=login_id, contact_key=None))
    conn.execute(update(deliveries).where(
        fields.recipient_type == "switching",
    ).values(recipient_type="extra"))


def latest_expiry_reminder_run(*, scheduled_only: bool = False) -> RowMapping | None:
    query = select(reminder_runs_table)
    if scheduled_only:
        query = query.where(reminder_runs_table.c.source == "scheduled")
    with get_engine().connect() as conn:
        return (
            conn.execute(query.order_by(reminder_runs_table.c.id.desc()).limit(1))
            .mappings()
            .first()
        )


def start_expiry_reminder_run(
    started_at: datetime,
    *,
    manual: bool,
    actor_id: int | None,
) -> int:
    with get_engine().begin() as conn:
        return conn.execute(
            insert(reminder_runs_table)
            .values(
                started_at=started_at,
                source="manual" if manual else "scheduled",
                actor_id=actor_id,
                status="started",
            )
            .returning(reminder_runs_table.c.id)
        ).scalar_one()


def finish_expiry_reminder_run(
    run_id: int,
    *,
    status: str,
    result: dict[str, object] | None,
) -> None:
    with get_engine().begin() as conn:
        conn.execute(
            update(reminder_runs_table)
            .where(reminder_runs_table.c.id == run_id)
            .values(finished_at=datetime.now(timezone.utc), status=status, result=result)
        )


def load_delivery_states(
    period: str,
    certificate_keys: list[str],
    *,
    earliest_recent: datetime,
) -> DeliveryStates:
    delivery = reminder_deliveries_table.c
    states: DeliveryStates = {}
    with get_engine().connect() as conn:
        for offset in range(0, len(certificate_keys), 500):
            rows = conn.execute(
                select(reminder_deliveries_table).where(
                    delivery.certificate_key.in_(certificate_keys[offset : offset + 500]),
                    or_(delivery.period == period, delivery.changed_at > earliest_recent),
                )
            )
            for row in rows:
                keys = [(row.certificate_key, row.recipient_type, row.recipient_id)]
                if row.contact_key:
                    keys.append((row.certificate_key, "extra", row.contact_key))
                if row.period == period:
                    for key in keys:
                        states[key] = DeliveryState(row.status, row.attempts)
                elif row.status in ("accepted", "sending", "uncertain"):
                    # Preserve the duplicate guard across the month boundary, even
                    # after a partial or uncertain send that left no certificate marker.
                    for key in keys:
                        states.setdefault(key, DeliveryState("recent", row.attempts))
    return states


class _DeliveryAlreadyClaimed(Exception):
    pass


def claim_deliveries(
    period: str,
    expected_certificates: dict[str, tuple[int, int]],
    recipient_type: str,
    recipient_id: int,
    run_id: int,
    now: datetime,
    *,
    guard_since: datetime | None,
    contact_key: str | None = None,
) -> bool:
    delivery = reminder_deliveries_table.c
    # En återinbjuden adress får ett nytt id men samma leveranshistorik hos företaget.
    if contact_key:
        identity = delivery.contact_key == contact_key
        conflict_key = list(reminder_contact_index.columns)
    else:
        identity = (
            (delivery.recipient_type == recipient_type) & (delivery.recipient_id == recipient_id)
        )
        conflict_key = list(reminder_deliveries_table.primary_key)
    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            dialect_insert = (
                postgresql_insert if conn.dialect.name == "postgresql" else sqlite_insert
            )
            insert_claim = dialect_insert(reminder_deliveries_table)
            claim = insert_claim.on_conflict_do_update(
                index_elements=conflict_key,
                set_={
                    "recipient_type": recipient_type,
                    "recipient_id": recipient_id,
                    "contact_key": contact_key,
                    "attempts": delivery.attempts + 1,
                    "status": "sending",
                    "changed_at": now,
                    "run_id": run_id,
                },
                where=(
                    (delivery.status == "failed")
                    & (delivery.attempts < MAX_DELIVERY_ATTEMPTS)
                    & (delivery.attempts + 1 == insert_claim.excluded.attempts)
                ),
            )
            ordered_keys = sorted(expected_certificates, key=lambda key: expected_certificates[key][0])
            pdf = user_pdfs_table.c
            for offset in range(0, len(ordered_keys), 100):
                keys = ordered_keys[offset : offset + 100]
                expected_pairs = {(expected_certificates[key][0], key) for key in keys}
                # Lås intygen i samma ordning före anspråket, även över periodgränsen.
                actual_pairs = set(conn.execute(
                    select(pdf.id, pdf.reminder_key)
                    .where(pdf.id.in_([pdf_id for pdf_id, _key in expected_pairs]))
                    .order_by(pdf.id)
                    .with_for_update()
                ))
                if actual_pairs != expected_pairs:
                    raise _DeliveryAlreadyClaimed
                rows = conn.execute(
                    claim.values(
                        [
                            {
                                "period": period,
                                "pdf_id": expected_certificates[key][0],
                                "certificate_key": key,
                                "recipient_type": recipient_type,
                                "recipient_id": recipient_id,
                                "contact_key": contact_key,
                                "attempts": expected_certificates[key][1] + 1,
                                "status": "sending",
                                "changed_at": now,
                                "run_id": run_id,
                            }
                            for key in keys
                        ]
                    ).returning(delivery.certificate_key)
                ).all()
                if len(rows) != len(keys):
                    # Roll back the entire batch to keep the confirmed group intact.
                    raise _DeliveryAlreadyClaimed
                if (
                    guard_since is not None
                    and conn.execute(
                        select(delivery.certificate_key)
                        .where(
                            delivery.certificate_key.in_(keys),
                            delivery.period != period,
                            identity,
                            delivery.changed_at > guard_since,
                            delivery.status.in_(("accepted", "sending", "uncertain")),
                        )
                        .limit(1)
                    ).first()
                ):
                    raise _DeliveryAlreadyClaimed
    except _DeliveryAlreadyClaimed:
        return False
    return True


def finish_deliveries(run_id: int, *, status: str, now: datetime) -> None:
    delivery = reminder_deliveries_table.c
    values: dict[str, object] = {"status": status, "changed_at": now}
    if status in ("suppressed", "released"):
        values = {"status": "failed", "attempts": delivery.attempts - 1, "changed_at": now}
    with get_engine().begin() as conn:
        conn.execute(
            update(reminder_deliveries_table)
            .where(delivery.run_id == run_id, delivery.status == "sending")
            .values(**values)
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
