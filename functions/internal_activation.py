from __future__ import annotations

import hmac
import logging
import os
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

from flask import current_app
from itsdangerous import BadData, URLSafeSerializer
from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    case,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.engine import Connection, Row
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import ColumnElement

from config_loader import is_dev_mode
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
MAX_MANUAL_RETRIES = 1
_MANUAL_RETRY_PENDING = "manuellt_aterforsok"
MAX_ACTIVATION_SELECTION = 25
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
    Column(
        "activated_user_id",
        Integer,
        ForeignKey(users_table.c.id, ondelete="SET NULL"),
        index=True,
    ),
    Column("invitation_id", String(32), unique=True),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("state", String(32), nullable=False),
    Column("error_code", String(32)),
    Column("attempts", Integer, nullable=False),
    Column("next_attempt_at", DateTime(timezone=True), nullable=False, index=True),
    Column("claim_id", String(32)),
    Column("claimed_until", DateTime(timezone=True)),
    Column("queued_at", DateTime(timezone=True)),
    Column("last_attempt_at", DateTime(timezone=True)),
    Column("history_version", Integer, nullable=False, server_default="0"),
    Column("manual_retries", Integer, nullable=False, server_default="0"),
)
activation = internal_activations_table.c
pending = pending_users_table.c


class ActivationConfigurationError(RuntimeError):
    pass


class ActivationResendBlocked(RuntimeError):
    pass


def _private_activation_serializer() -> URLSafeSerializer:
    secret = current_app.secret_key
    if not secret:
        raise ActivationConfigurationError("Webbplatsens signeringsnyckel saknas.")
    return URLSafeSerializer(secret, salt="privatkonto-aktiveringsgeneration")


def sign_private_activation(personnummer_hash: str, generation: str) -> str:
    return _private_activation_serializer().dumps([personnummer_hash, generation])


def read_private_activation(token: str, personnummer_hash: str) -> str | None:
    try:
        values = _private_activation_serializer().loads(token)
    except BadData:
        return None
    if (
        isinstance(values, list)
        and len(values) == 2
        and values[0] == personnummer_hash
        and isinstance(values[1], str)
    ):
        return values[1]
    return None


@dataclass(frozen=True)
class ActivationHistoryItem:
    id: str
    pending_user_id: int | None
    activated_user_id: int | None
    queued_at: datetime | None
    last_attempt_at: datetime | None
    status: str
    error_code: str | None
    attempts: int
    recipient: str | None
    version: int
    retryable: bool
    recipient_version: str | None = None


def load_activation_key() -> bytes:
    if is_dev_mode():
        from functions.debug_data import debug_secret_key

        # Separera testlänkarnas signering från både sessioner och driftens nyckelfil.
        return hmac.digest(debug_secret_key().encode(), b"debug-activation", "sha256")
    path = os.getenv("INTERNAL_ACTIVATION_KEY_FILE", "")
    if path:
        try:
            key = Path(path).read_bytes().strip()
        except OSError:
            key = b""
        if len(key) >= 32:
            return key
    raise ActivationConfigurationError("Aktiveringsnyckeln saknas eller är ogiltig.")


def _queued_values(now: datetime) -> dict:
    return {
        "invitation_id": uuid4().hex,
        "expires_at": now + timedelta(hours=VALID_HOURS),
        "state": "koat",
        "error_code": None,
        "attempts": 0,
        "queued_at": now,
        "next_attempt_at": now,
        "claim_id": None,
        "claimed_until": None,
    }


def queue_activation(conn: Connection, pending_user_id: int) -> str:
    # Nytt jobb och eventuell omsändning ingår i anroparens transaktion.
    values = _queued_values(datetime.now(timezone.utc))
    job_id = conn.scalar(
        select(activation.id).where(activation.pending_user_id == pending_user_id)
    )
    if job_id is not None:
        conn.execute(
            update(internal_activations_table)
            .where(activation.id == job_id)
            .values(
                **values,
                history_version=activation.history_version + 1,
                manual_retries=0,
            )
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
            select(activation.state, activation.error_code, activation.claimed_until)
            .where(activation.id == activation_id)
        ).first()
        if found is not None:
            now = datetime.now(timezone.utc)
            status, error_code = _delivery_status(found, now)
            # Import-API:t behåller sina dokumenterade statusvärden.
            if status in ("koat", "skickar"):
                return "koat", None
            if status == "osakert":
                return "misslyckat", error_code
            if error_code == "smtp_avstangt":
                return status, "smtp_konfigurationsfel"
            return status, error_code
    return "ej_aktuellt", None


def _protected_email(email: str | None) -> str | None:
    if not email:
        return None
    try:
        local, domain = email_service.normalize_valid_email(email).split("@", 1)
    except ValueError:
        return None
    return f"{local[0]}***@{domain[0]}***"


def _recipient_version(job_id: str, email: str, key: bytes) -> str:
    message = f"aktiveringsutskick\0{job_id}\0{email}".encode()
    return hmac.digest(key, message, "sha256").hex()


def _activation_history_query():
    return (
        select(
            activation.id,
            activation.pending_user_id,
            activation.activated_user_id,
            activation.queued_at,
            activation.last_attempt_at,
            activation.claimed_until,
            activation.state,
            activation.error_code,
            activation.attempts,
            activation.history_version,
            activation.manual_retries,
            func.coalesce(pending.email, users_table.c.email).label("email"),
        )
        .outerjoin(pending_users_table, activation.pending_user_id == pending.id)
        .outerjoin(users_table, activation.activated_user_id == users_table.c.id)
    )


def _delivery_status(row: Row, now: datetime) -> tuple[str, str | None]:
    if row.state == "koat" and row.error_code == _MANUAL_RETRY_PENDING:
        return "koat", None
    if row.state == "skickar" and (
        row.claimed_until is None or _as_utc(row.claimed_until) <= now
    ):
        return "osakert", "smtp_osakert"
    return row.state, row.error_code


def _activation_history_item(
    row: Row, now: datetime, confirmation_key: bytes | None = None
) -> ActivationHistoryItem:
    status, error_code = _delivery_status(row, now)
    recipient = _protected_email(row.email)
    return ActivationHistoryItem(
        id=row.id,
        pending_user_id=row.pending_user_id,
        activated_user_id=row.activated_user_id,
        queued_at=row.queued_at,
        # Jobbet behåller historiken vid adressbyte. Visa bara försök för aktuell mottagare.
        last_attempt_at=row.last_attempt_at if row.attempts else None,
        status=status,
        error_code=error_code,
        attempts=row.attempts,
        recipient=recipient,
        version=row.history_version,
        retryable=(
            status == "misslyckat"
            and row.pending_user_id is not None
            and row.manual_retries < MAX_MANUAL_RETRIES
            and recipient is not None
            and email_service.email_delivery_mode(row.email) != "disabled"
        ),
        recipient_version=(
            _recipient_version(row.id, row.email, confirmation_key)
            if recipient is not None and confirmation_key is not None
            else None
        ),
    )


def pending_activation_item(conn: Connection, pending_user_id: int) -> ActivationHistoryItem | None:
    row = conn.execute(
        _activation_history_query().where(activation.pending_user_id == pending_user_id)
    ).one_or_none()
    return _activation_history_item(row, datetime.now(timezone.utc)) if row is not None else None


def list_activation_history(
    *,
    page: int = 1,
    page_size: int = 25,
    failed_only: bool = False,
    pending_user_id: int | None = None,
    activated_user_id: int | None = None,
) -> tuple[list[ActivationHistoryItem], int]:
    now = datetime.now(timezone.utc)
    page_size = min(max(page_size, 1), 100)
    query = _activation_history_query()
    if failed_only:
        query = query.where(
            or_(
                activation.state.in_(("misslyckat", "osakert")),
                (activation.state == "skickar")
                & or_(activation.claimed_until.is_(None), activation.claimed_until <= now),
            )
        )
    if pending_user_id is not None:
        query = query.where(activation.pending_user_id == pending_user_id)
    if activated_user_id is not None:
        query = query.where(activation.activated_user_id == activated_user_id)
    latest = case(
        (activation.queued_at > activation.last_attempt_at, activation.queued_at),
        else_=func.coalesce(activation.last_attempt_at, activation.queued_at),
    )
    with get_engine().connect() as conn:
        total = conn.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = conn.execute(
            query.order_by(latest.desc().nulls_last(), activation.id)
            .offset((max(page, 1) - 1) * page_size)
            .limit(page_size)
        )
        return [_activation_history_item(row, now) for row in rows], total


def activation_retry_candidates(
    ids: Sequence[str], *, confirmation_key: bytes | None = None
) -> list[ActivationHistoryItem]:
    if not ids or len(ids) > MAX_ACTIVATION_SELECTION:
        return []
    now = datetime.now(timezone.utc)
    query = _activation_history_query().where(activation.id.in_(ids))
    with get_engine().connect() as conn:
        items = {
            row.id: _activation_history_item(row, now, confirmation_key)
            for row in conn.execute(query)
        }
        return [items[job_id] for job_id in dict.fromkeys(ids) if job_id in items]


def _pending_delivery(conn: Connection, condition: ColumnElement[bool]) -> Row | None:
    return conn.execute(
        select(internal_activations_table, pending.personnummer, pending.email)
        .join(pending_users_table, activation.pending_user_id == pending.id)
        .where(condition)
    ).one_or_none()


def _schedule_resend(conn: Connection, job: Row, now: datetime) -> None:
    if job.state in {"skickar", "osakert"} or (
        job.claimed_until is not None and _as_utc(job.claimed_until) > now
    ):
        raise ActivationResendBlocked("Utskicket pågår eller har ett osäkert resultat.")
    if job.state not in {"koat", "accepterat_av_smtp", "misslyckat"}:
        raise ActivationResendBlocked("Aktiveringsutskicket är inte längre aktuellt.")
    manual_retry = job.state == "misslyckat"
    if manual_retry:
        if job.manual_retries >= MAX_MANUAL_RETRIES:
            raise ActivationResendBlocked("Gränsen för manuella återförsök har nåtts.")
        if email_service.email_delivery_mode(job.email) == "disabled":
            raise ActivationResendBlocked("E-postutskick till mottagaren är avstängda.")

    values = _queued_values(now)
    # Samma mottagare behåller tidigare försök och sitt manuella återförsöksutrymme.
    del values["attempts"]
    # Markera bara reservationen i kön. När sändningen startar rensas markeringen
    # så att senare automatiska försök inte kan återställa ett förbrukat försök.
    if manual_retry or job.error_code == _MANUAL_RETRY_PENDING:
        values["error_code"] = _MANUAL_RETRY_PENDING
    result = conn.execute(
        update(internal_activations_table)
        .where(
            activation.id == job.id,
            activation.history_version == job.history_version,
            activation.state == job.state,
            or_(activation.claimed_until.is_(None), activation.claimed_until <= now),
            activation.pending_user_id.in_(
                select(pending.id).where(
                    pending.id == job.pending_user_id,
                    pending.email == job.email,
                )
            ),
        )
        .values(
            **values,
            history_version=activation.history_version + 1,
            manual_retries=activation.manual_retries + int(manual_retry),
        )
    )
    if result.rowcount != 1:
        raise ActivationResendBlocked("Utskicket har ändrats. Ladda om sidan.")


def request_pending_activation(
    conn: Connection, pending_user_id: int,
) -> Literal["queued", "accepted", "requeued"] | None:
    """Hantera ett konto som redan använder kön inom anroparens kontotransaktion."""
    job = _pending_delivery(conn, activation.pending_user_id == pending_user_id)
    if job is None:
        return None
    now = datetime.now(timezone.utc)
    if _as_utc(job.expires_at) > now and job.state in {"koat", "accepterat_av_smtp"}:
        return "queued" if job.state == "koat" else "accepted"
    _schedule_resend(conn, job, now)
    return "requeued"


def retry_activation_attempt(
    job_id: str,
    expected_version: int,
    actor: str,
    *,
    expected_recipient_version: str | None = None,
    confirmation_key: bytes | None = None,
) -> str:
    with get_engine().begin() as conn:
        row = _pending_delivery(conn, activation.id == job_id)
        if row is None:
            return "Kontot väntar inte längre på aktivering."
        lock_private_account_writes(conn, row.personnummer)
        if _protected_email(row.email) is None:
            return "Kontot saknar en giltig e-postadress."
        if confirmation_key is not None and (
            expected_recipient_version is None
            or not hmac.compare_digest(
                _recipient_version(job_id, row.email, confirmation_key), expected_recipient_version
            )
        ):
            return "Kontots e-postadress har ändrats. Förhandsgranska urvalet igen."
        if row.state != "misslyckat" or row.history_version != expected_version:
            return "Utskicket har ändrats eller kan inte återförsökas."
        try:
            _schedule_resend(conn, row, datetime.now(timezone.utc))
        except ActivationResendBlocked:
            return "Utskicket har ändrats eller kan inte återförsökas."
        log_admin_action(actor, "köade om aktiveringsmejl", "", conn=conn, object_type="utskick")
    return "Ett nytt aktiveringsmejl har köats till kontots sparade adress."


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
    conn: Connection, pending_user_id: int, *, invitation_id: str | None = None
) -> bool:
    criteria = activation.pending_user_id == pending_user_id
    if invitation_id is not None:
        criteria &= activation.invitation_id == invitation_id
        criteria &= activation.expires_at > datetime.now(timezone.utc)
    terminal = activation.state.in_(("accepterat_av_smtp", "osakert", "misslyckat"))
    result = conn.execute(
        update(internal_activations_table)
        .where(criteria)
        .values(
            pending_user_id=None,
            invitation_id=None,
            state=case(
                (terminal, activation.state),
                (activation.state == "skickar", "osakert"),
                else_="ej_aktuellt",
            ),
            error_code=case(
                (terminal, activation.error_code),
                (activation.state == "skickar", "smtp_osakert"),
                else_=None,
            ),
            history_version=activation.history_version + 1,
            claim_id=None,
            claimed_until=None,
        )
    )
    return result.rowcount == 1


def discard_internal_activation(conn: Connection, personnummer_hash: str) -> None:
    pending_user_id = _pending_activation_id(conn, personnummer_hash)
    if pending_user_id is not None:
        _retire_pending_activation(conn, pending_user_id)
    conn.execute(
        update(internal_activations_table)
        .where(
            activation.activated_user_id.in_(
                select(users_table.c.id).where(users_table.c.personnummer == personnummer_hash)
            )
        )
        .values(activated_user_id=None, history_version=activation.history_version + 1)
    )


def requeue_internal_activation(personnummer_hash: str, admin_name: str) -> bool:
    with get_engine().begin() as conn:
        lock_private_account_writes(conn, personnummer_hash)
        job = _pending_delivery(conn, pending.personnummer == personnummer_hash)
        if job is None:
            return False
        if job.state == "koat":
            raise ActivationResendBlocked("Utskicket pågår eller har ett osäkert resultat.")
        _schedule_resend(conn, job, datetime.now(timezone.utc))
        log_admin_action(admin_name, "köade en ny skapa-konto-länk", f"jobb={job.id}", conn=conn)
    return True


def _signature(key: bytes, invitation_id: str, email: str) -> str:
    # Bind länken till den sparade mottagaren så att ändrad e-post ogiltigförklarar den.
    message = f"aktivering-av-privatkonto\0{invitation_id}\0{email}".encode()
    return hmac.digest(key, message, "sha256").hex()


def _as_utc(value: datetime) -> datetime:
    # SQLite lagrar UTC-tider utan tidszonsinformation.
    return value.replace(tzinfo=value.tzinfo or timezone.utc)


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
        select(
            pending_users_table,
            activation.invitation_id,
            activation.id.label("activation_job_id"),
        )
        .join(internal_activations_table, activation.pending_user_id == pending.id)
        .where(activation.invitation_id == invitation_id)
        .where(activation.expires_at > datetime.now(timezone.utc))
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
    from services.account_email_changes import cancel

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
            if not _retire_pending_activation(conn, row.id, invitation_id=row.invitation_id):
                return False
            cancel(conn, kind="pending", account_id=row.id)
            conn.execute(delete(pending_users_table).where(pending.id == row.id))
            created = conn.execute(
                insert(users_table).values(
                    email=row.email,
                    orgnr_normalized=row.orgnr_normalized or "",
                    password=password_hash,
                    username=row.username,
                    personnummer=row.personnummer,
                )
            )
            conn.execute(
                update(internal_activations_table)
                .where(activation.id == row.activation_job_id)
                .values(activated_user_id=created.inserted_primary_key[0])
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


def _mark_delivery_started(row: Row, claim_id: str) -> bool:
    # Bara övergivna anspråk från före utskicksstart får hämtas igen.
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        started = conn.execute(
            update(internal_activations_table)
            .where(
                activation.id == row.id,
                activation.claim_id == claim_id,
                activation.state == "koat",
                activation.claimed_until > now,
            )
            .values(
                state="skickar",
                error_code=None,
                attempts=activation.attempts + 1,
                last_attempt_at=now,
                history_version=activation.history_version + 1,
            )
        )
        return started.rowcount == 1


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
            activation.state == "skickar",
            pending.email == row.email,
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


class _ClaimExpiredBeforeSend(Exception):
    pass


def _deliver_activation(row: Row, claim_id: str, key: bytes) -> bool:
    with _activation_delivery_claim(row, claim_id) as claimed_until:
        if claimed_until is None:
            return False
        now = datetime.now(timezone.utc)
        expires_at = _as_utc(row.expires_at)
        if expires_at <= now:
            raise email_service.EmailDeliveryError(
                "aktiveringslank_utgangen", "Aktiveringslänken har gått ut."
            )
        if _as_utc(claimed_until) <= now:
            raise _ClaimExpiredBeforeSend

        if email_service.email_delivery_mode(row.email) == "disabled":
            raise email_service.EmailDeliveryError("smtp_avstangt", "E-postutskick är avstängda.")
        token = f"{row.invitation_id}.{_signature(key, row.invitation_id, row.email)}"
        link = email_service.build_app_url(f"{ACTIVATION_PATH}?token={token}")
        try:
            destination = urlsplit(link)
        except ValueError:
            raise ActivationConfigurationError("Webbplatsens publika adress är ogiltig.") from None
        local_debug_url = (
            is_dev_mode() and destination.scheme == "http"
            and destination.hostname in {"localhost", "127.0.0.1", "::1"}
        )
        if (
            (destination.scheme != "https" and not local_debug_url)
            or not destination.hostname
            or destination.username is not None
        ):
            raise ActivationConfigurationError("Webbplatsens publika adress måste använda HTTPS.")

        if email_service.send_creation_email(row.email, link, expires_at=expires_at) is False:
            raise email_service.EmailDeliveryError("smtp_avstangt", "E-postutskick är avstängda.")
    return True


def dispatch_next_activation(key: bytes) -> bool:
    claimed = _claim_activation()
    if claimed is None:
        return False
    row, claim_id = claimed
    if not _mark_delivery_started(row, claim_id):
        return True
    state = "accepterat_av_smtp"
    error_code = None
    manual_retries = row.manual_retries
    next_attempt_at = datetime.now(timezone.utc)
    try:
        if not _deliver_activation(row, claim_id, key):
            state = "ej_aktuellt"
    except _ClaimExpiredBeforeSend:
        # Bara den egna processen vet att SMTP ännu inte har anropats.
        # Återställ dess reservation utan att förbruka försöket eller byta länk.
        with get_engine().begin() as conn:
            conn.execute(
                update(internal_activations_table)
                .where(
                    activation.id == row.id,
                    activation.claim_id == claim_id,
                    activation.state == "skickar",
                    activation.invitation_id == row.invitation_id,
                )
                .values(
                    state="koat",
                    claim_id=None,
                    claimed_until=None,
                    attempts=row.attempts,
                    last_attempt_at=row.last_attempt_at,
                    error_code=row.error_code,
                    history_version=activation.history_version + 1,
                )
            )
        return True
    except email_service.EmailDeliveryError as exc:
        state, error_code = "misslyckat", exc.code
        if exc.code == "smtp_osakert":
            state = "osakert"
        elif exc.code == "smtp_avstangt":
            if row.error_code == _MANUAL_RETRY_PENDING and manual_retries > 0:
                manual_retries -= 1
        elif exc.retryable and row.attempts < len(RETRY_DELAYS_MINUTES):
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
                error_code=error_code,
                manual_retries=manual_retries,
                history_version=activation.history_version + 1,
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
