from __future__ import annotations

import hmac
import logging
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    delete,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.engine import Connection, Row
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.database import get_engine, metadata, pending_users_table, users_table
from functions.emails import service as email_service
from functions.hashing import hash_password
from functions.logging import configure_module_logger
from functions.pdf_storage import pdf_read_connection
from functions.private_account_lock import lock_private_account_writes
from functions.users import verify_certificate


logger = configure_module_logger(__name__)
ACTIVATION_PATH = "/aktivera-privatkonto"
VALID_HOURS = 48
RETRY_DELAYS_MINUTES = (1, 5, 15, 60)
CLAIM_DURATION = timedelta(minutes=10)
ACTIVATION_TOKEN = re.compile(r"([0-9a-f]{32})\.([0-9a-f]{64})")

internal_activations_table = Table(
    "internal_activations",
    metadata,
    Column("id", String(32), primary_key=True),
    Column(
        "pending_user_id",
        Integer,
        ForeignKey(pending_users_table.c.id, ondelete="SET NULL"),
        unique=True,
    ),
    Column("invitation_id", String(32), unique=True),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("state", String(32), nullable=False),
    Column("error_code", String(32)),
    Column("attempts", Integer, nullable=False),
    Column("last_attempt_at", DateTime(timezone=True), nullable=True),
    Column("next_attempt_at", DateTime(timezone=True), nullable=False, index=True),
    Column("claim_id", String(32)),
    Column("claimed_until", DateTime(timezone=True)),
)
activation = internal_activations_table.c
pending = pending_users_table.c


class ActivationConfigurationError(RuntimeError):
    pass


def load_activation_key() -> bytes:
    path = os.getenv("INTERNAL_ACTIVATION_KEY_FILE", "")
    if path:
        try:
            key = Path(path).read_bytes().strip()
        except OSError:
            key = b""
        if len(key) >= 32:
            return key
    raise ActivationConfigurationError("Aktiveringsnyckeln saknas eller är ogiltig.")


def queue_activation(conn: Connection, pending_user_id: int) -> str:
    # Nytt jobb och eventuell omsändning ingår i anroparens transaktion.
    now = datetime.now(timezone.utc)
    values = {
        "invitation_id": uuid4().hex,
        "expires_at": now + timedelta(hours=VALID_HOURS),
        "state": "koat",
        "error_code": None,
        "attempts": 0,
        "next_attempt_at": now,
        "claim_id": None,
        "claimed_until": None,
    }
    job_id = conn.scalar(
        select(activation.id).where(activation.pending_user_id == pending_user_id)
    )
    if job_id is not None:
        conn.execute(
            update(internal_activations_table).where(activation.id == job_id).values(**values)
        )
        return job_id
    job_id = uuid4().hex
    conn.execute(
        insert(internal_activations_table).values(
            id=job_id, pending_user_id=pending_user_id, **values
        )
    )
    return job_id


def get_activation_status(conn: Connection, activation_id: str | None) -> tuple[str, str | None]:
    if activation_id is not None:
        found = conn.execute(
            select(activation.state, activation.error_code).where(activation.id == activation_id)
        ).first()
        if found is not None:
            return found.state, found.error_code
    return "ej_aktuellt", None


def _pending_activation_id(conn: Connection, personnummer_hash: str) -> int | None:
    return conn.scalar(
        select(pending.id)
        .join(internal_activations_table, activation.pending_user_id == pending.id)
        .where(pending.personnummer == personnummer_hash)
    )


def has_internal_activation(conn: Connection, personnummer_hash: str) -> bool:
    return _pending_activation_id(conn, personnummer_hash) is not None


def is_internal_pending_account(personnummer_hash: str) -> bool:
    with get_engine().connect() as conn:
        return has_internal_activation(conn, personnummer_hash)


def _retire_pending_activation(
    conn: Connection, pending_user_id: int, state: str, *, invitation_id: str | None = None
) -> bool:
    criteria = activation.pending_user_id == pending_user_id
    if invitation_id is not None:
        criteria &= activation.invitation_id == invitation_id
        criteria &= activation.expires_at > datetime.now(timezone.utc)
    result = conn.execute(
        update(internal_activations_table)
        .where(criteria)
        .values(
            pending_user_id=None,
            invitation_id=None,
            state=state,
            error_code=None,
            claim_id=None,
            claimed_until=None,
        )
    )
    return result.rowcount == 1


def discard_internal_activation(conn: Connection, personnummer_hash: str) -> None:
    pending_user_id = _pending_activation_id(conn, personnummer_hash)
    if pending_user_id is not None:
        _retire_pending_activation(conn, pending_user_id, "ej_aktuellt")


def requeue_internal_activation(personnummer_hash: str, admin_name: str) -> bool:
    with get_engine().begin() as conn:
        lock_private_account_writes(conn, personnummer_hash)
        pending_user_id = _pending_activation_id(conn, personnummer_hash)
        if pending_user_id is None:
            return False
        if conn.scalar(select(pending.blocked).where(pending.id == pending_user_id)):
            raise ValueError("Det väntande kontot är spärrat.")
        job_id = queue_activation(conn, pending_user_id)
        log_admin_action(admin_name, "köade en ny skapa-konto-länk", f"jobb={job_id}", conn=conn)
    return True


def _signature(key: bytes, invitation_id: str, email: str) -> str:
    # Bind länken till den sparade mottagaren så att ändrad e-post ogiltigförklarar den.
    message = f"aktivering-av-privatkonto\0{invitation_id}\0{email}".encode()
    return hmac.digest(key, message, "sha256").hex()


def _active_invitation(conn: Connection, token: str) -> Row | None:
    match = ACTIVATION_TOKEN.fullmatch(token)
    if match is None:
        return None
    try:
        key = load_activation_key()
    except ActivationConfigurationError:
        logger.warning("Aktiveringslänk kunde inte verifieras eftersom aktiveringsnyckeln saknas.")
        return None
    invitation_id, signature = match.groups()
    row = conn.execute(
        select(pending_users_table, activation.state, activation.invitation_id)
        .join(internal_activations_table, activation.pending_user_id == pending.id)
        .where(activation.invitation_id == invitation_id)
        .where(activation.expires_at > datetime.now(timezone.utc))
        .where(pending.blocked.is_(False))
    ).first()
    if row is not None and hmac.compare_digest(
        _signature(key, invitation_id, row.email), signature
    ):
        return row
    return None


def has_valid_activation_token(token: str) -> bool:
    with get_engine().connect() as conn:
        return _active_invitation(conn, token) is not None


def activate_with_token(token: str, password: str) -> bool:
    password_hash = hash_password(password)
    try:
        with get_engine().begin() as conn:
            candidate = _active_invitation(conn, token)
            if candidate is None:
                return False
            lock_private_account_writes(conn, candidate.personnummer)
            row = _active_invitation(conn, token)
            if row is None:
                return False
            lock_private_account_writes(conn, emails=(row.email,))
            state = "accepterat_av_smtp" if row.state == "accepterat_av_smtp" else "ej_aktuellt"
            if not _retire_pending_activation(
                conn, row.id, state, invitation_id=row.invitation_id
            ):
                return False
            conn.execute(delete(pending_users_table).where(pending.id == row.id))
            conn.execute(
                insert(users_table).values(
                    email=row.email,
                    orgnr_normalized=row.orgnr_normalized or "",
                    password=password_hash,
                    username=row.username,
                    personnummer=row.personnummer,
                    session_version=uuid4().hex,
                )
            )
    except IntegrityError:
        logger.warning("Kunde inte aktivera privatkontot på grund av en kontokonflikt.")
        return False
    verify_certificate.cache_clear()
    return True


def _claim_activation() -> tuple[Row, str] | None:
    now = datetime.now(timezone.utc)
    claimable = (
        activation.state == "koat",
        activation.next_attempt_at <= now,
        or_(activation.claimed_until.is_(None), activation.claimed_until <= now),
    )
    with get_engine().begin() as conn:
        candidates = (
            select(internal_activations_table, pending.email)
            .join(pending_users_table, pending.id == activation.pending_user_id)
            .where(*claimable)
            .where(pending.blocked.is_(False))
            .order_by(activation.next_attempt_at, activation.id)
            .limit(1)
        )
        if conn.dialect.name == "postgresql":
            candidates = candidates.with_for_update(of=internal_activations_table, skip_locked=True)
        row = conn.execute(candidates).first()
        if row is None:
            return None
        claim_id = uuid4().hex
        claimed = conn.execute(
            update(internal_activations_table)
            .where(activation.id == row.id, activation.invitation_id == row.invitation_id)
            .where(*claimable)
            .values(claim_id=claim_id, claimed_until=now + CLAIM_DURATION)
        )
        if claimed.rowcount != 1:
            return None
        return row, claim_id


@contextmanager
def _activation_delivery_claim(row: Row, claim_id: str) -> Iterator[datetime | None]:
    # En adressändring eller omköning kan ha ersatt jobbet sedan det hämtades.
    query = (
        select(activation.claimed_until)
        .join(pending_users_table, pending.id == activation.pending_user_id)
        .where(
            activation.id == row.id,
            activation.invitation_id == row.invitation_id,
            activation.claim_id == claim_id,
            pending.email == row.email,
            pending.blocked.is_(False),
        )
    )
    with pdf_read_connection() as conn:
        if conn.dialect.name == "postgresql":
            # Håll just jobbets rad låst tills SMTP är klart, så att en
            # adressändring för kontot inte kan sparas mitt under utskicket.
            yield conn.scalar(query.with_for_update(of=internal_activations_table))
            return
        claimed_until = conn.scalar(query)
    yield claimed_until


def _deliver_activation(row: Row, claim_id: str, key: bytes) -> bool:
    with _activation_delivery_claim(row, claim_id) as claimed_until:
        if claimed_until is None:
            return False
        # SQLite lagrar UTC-tider utan tidszonsinformation.
        claim_deadline = claimed_until.replace(tzinfo=claimed_until.tzinfo or timezone.utc)
        now = datetime.now(timezone.utc)
        if claim_deadline <= now:
            return False

        expires_at = row.expires_at.replace(tzinfo=row.expires_at.tzinfo or timezone.utc)
        if expires_at <= now:
            raise email_service.EmailDeliveryError(
                "aktiveringslank_utgangen", "Aktiveringslänken har gått ut."
            )

        if email_service.should_disable_email_sending():
            raise ActivationConfigurationError("E-postutskick är avstängda.")
        token = f"{row.invitation_id}.{_signature(key, row.invitation_id, row.email)}"
        link = email_service._build_app_url(f"{ACTIVATION_PATH}?token={token}")
        try:
            destination = urlsplit(link)
        except ValueError:
            raise ActivationConfigurationError("Webbplatsens publika adress är ogiltig.") from None
        if (
            destination.scheme != "https"
            or not destination.hostname
            or destination.username is not None
        ):
            raise ActivationConfigurationError("Webbplatsens publika adress måste använda HTTPS.")

        email_service.send_creation_email(row.email, link, expires_at=expires_at)
    return True


def dispatch_next_activation(key: bytes) -> bool:
    claimed = _claim_activation()
    if claimed is None:
        return False
    row, claim_id = claimed
    state = "accepterat_av_smtp"
    error_code = None
    next_attempt_at = datetime.now(timezone.utc)
    try:
        if not _deliver_activation(row, claim_id, key):
            return True
    except email_service.EmailDeliveryError as exc:
        state, error_code = "misslyckat", exc.code
        if exc.retryable and row.attempts < len(RETRY_DELAYS_MINUTES):
            state = "koat"
            next_attempt_at = datetime.now(timezone.utc) + timedelta(
                minutes=RETRY_DELAYS_MINUTES[row.attempts]
            )
    except ActivationConfigurationError:
        state, error_code = "misslyckat", "smtp_konfigurationsfel"
    except ValueError:
        state, error_code = "misslyckat", "smtp_mottagare_avvisad"

    with get_engine().begin() as conn:
        result = conn.execute(
            update(internal_activations_table)
            .where(activation.id == row.id, activation.claim_id == claim_id)
            .values(
                state=state,
                error_code=error_code if state == "misslyckat" else None,
                attempts=row.attempts + 1,
                last_attempt_at=datetime.now(timezone.utc),
                next_attempt_at=next_attempt_at,
                claim_id=None,
                claimed_until=None,
            )
        )
    if result.rowcount == 1:
        logger.log(
            logging.INFO if state == "accepterat_av_smtp" else logging.WARNING,
            "Aktiveringsmejl jobb=%s status=%s felkod=%s försök=%d",
            row.id,
            state,
            error_code or "-",
            row.attempts + 1,
        )
    return True


# Copyright (c) Liam Suorsa and Mika Suorsa
