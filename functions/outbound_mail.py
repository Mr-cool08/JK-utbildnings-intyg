from __future__ import annotations

import hmac
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Sequence
from uuid import uuid4

from sqlalchemy import (
    Column,
    DateTime,
    Index,
    Integer,
    String,
    Table,
    func,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, Row
from sqlalchemy.sql import Select

from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    get_engine,
    metadata,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisors_table,
    users_table,
)
from functions.emails import service as email_service
from functions.hashing import (
    email_lookup_values, hash_value, normalize_email_reference,
)
from functions.internal_activation import (
    has_internal_activation, internal_activations_table, sign_private_activation,
)
from functions.organization_links import organization_supervisor_portal
from functions.password_resets import create_account_reset_token
from functions.supervisors import get_company_portal_logins, pending_supervisor_activation_token


logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 3
MAX_BATCH_SIZE = 10
PAGE_SIZE = 25
RUNNING_TIMEOUT = timedelta(minutes=15)
RESET_RETRY_PERIOD = timedelta(hours=48)
REGISTRATION_ACTIVATION = "private_registration_activation"
COMPANY_APPLICATION_ACTIVATION = "application_company_activation"
COMPANY_APPLICATION_RESET = "application_company_reset"
_COMPANY_APPLICATION_KINDS = (COMPANY_APPLICATION_ACTIVATION, COMPANY_APPLICATION_RESET)

mail_deliveries_table = Table(
    "admin_mail_deliveries",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("operation_key", String(64), unique=True, nullable=False),
    Column("kind", String(40), nullable=False),
    Column("object_id", Integer, nullable=False),
    Column("account_id", Integer),
    Column("account_binding", String(64)),
    Column("state", String(16), nullable=False),
    Column("error_code", String(36)),
    Column("attempts", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("last_attempt_at", DateTime(timezone=True)),
    Index("ix_admin_mail_deliveries_state_id", "state", "id"),
    Index("ix_admin_mail_deliveries_kind_object_id", "kind", "object_id", "id"),
    Index("ix_admin_mail_deliveries_kind_account_id", "kind", "account_id", "id"),
)
delivery = mail_deliveries_table.c

KIND_LABELS = {
    "private_activation": "Aktivering av privatkonto",
    REGISTRATION_ACTIVATION: "Aktivering vid privat registrering",
    "company_activation": "Aktivering av företagskonto",
    "private_reset": "Återställning av privatkonto",
    "company_reset": "Återställning av företagskonto",
    "application_private_activation": "Godkännande och privat aktivering",
    COMPANY_APPLICATION_ACTIVATION: "Godkännande och företagsaktivering",
    COMPANY_APPLICATION_RESET: "Godkännande och åtkomst till företagskonto",
    "application_rejected": "Avslag på ansökan",
    "application_received": "Avisering till support om ny ansökan",
    "organization_link_approved": "Godkänd företagskoppling",
    "organization_link_rejected": "Avslagen företagskoppling",
}
STATUS_LABELS = {
    "queued": "Väntar på sändning",
    "running": "Sändning pågår",
    "accepted": "Accepterat av e-postservern",
    "failed": "Misslyckat",
    "uncertain": "Osäkert utfall",
    "disabled": "Utskick avstängt",
    "obsolete": "Inte längre aktuellt",
    "changed": "Urvalet har ändrats",
}
ERROR_REASONS = {
    "smtp_konfigurationsfel": "E-posttjänstens inställningar eller inloggning gick inte att använda.",
    "smtp_mottagare_avvisad": "E-postservern avvisade mottagaren.",
    "smtp_anslutningsfel": "Anslutningen till e-postservern kunde inte upprättas eller förberedelsen avbröts.",
    "smtp_utskicksfel": "E-postservern avvisade meddelandet.",
    "smtp_osakert": "E-postserverns besked saknas. Meddelandet kan ha accepterats.",
    "interrupted": "Inget sändningsbesked sparades. Meddelandet kan ha accepterats.",
    "recipient_missing": "En giltig aktuell e-postadress saknas för det här objektet.",
    "object_changed": "Kontot, beslutet eller kopplingen är inte längre aktuellt för utskicket.",
    "reset_expired": "Begäran är äldre än 48 timmar. Öppna kontot för en ny återställning.",
    "preparation_failed": "Ett tillfälligt fel uppstod när utskicket förbereddes.",
    "selection_changed": "Status eller mottagare har ändrats sedan förhandsgranskningen.",
}
DEFINITE_SMTP_CODES = {
    "smtp_konfigurationsfel",
    "smtp_mottagare_avvisad",
    "smtp_anslutningsfel",
    "smtp_utskicksfel",
}

ACCOUNT_KINDS = {
    "private_activation": pending_users_table,
    REGISTRATION_ACTIVATION: pending_users_table,
    "company_activation": pending_supervisors_table,
    "private_reset": users_table,
    "company_reset": supervisors_table,
    "application_private_activation": pending_users_table,
    COMPANY_APPLICATION_ACTIVATION: pending_supervisors_table,
    COMPANY_APPLICATION_RESET: supervisors_table,
}


@dataclass(frozen=True)
class Target:
    email: str
    identity: str | None = None
    company_name: str | None = None
    context: str | None = None
    activation_generation: str | None = None


@dataclass(frozen=True)
class DeliveryResult:
    state: str
    error_code: str | None = None

    @property
    def message(self) -> str:
        return ERROR_REASONS.get(self.error_code or "") or STATUS_LABELS[self.state]


class UnavailableTarget(ValueError):
    pass


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _address(value: str | None) -> str:
    if value is not None:
        try:
            return email_service.normalize_valid_email(value)
        except ValueError:
            pass
    raise UnavailableTarget("recipient_missing")


def mask_recipient(email: str) -> str:
    local, _, domain = email.partition("@")
    suffix = domain.rsplit(".", 1)[-1]
    return f"{local[:1]}•••@{domain[:1]}•••.{suffix}"


def _person_binding(
    table: Table, account_id: int, identity: str, generation: str | None = None,
) -> str:
    if generation is not None:
        identity = f"{identity}:{generation}"
    return hash_value(f"mail-account:{table.name}:{account_id}:{identity}")


def _binding(account: Row, table: Table) -> str:
    if table is pending_users_table:
        return _person_binding(table, account.id, account.personnummer, account.activation_generation)
    if table is users_table:
        return _person_binding(table, account.id, account.personnummer)
    # These tables lack a durable person identity. Require a new explicit send
    # if the account address changed since this dispatch was reserved.
    identity = f"{_utc(account.created_at).isoformat()}:{account.email}"
    return hash_value(f"mail-account:{table.name}:{account.id}:{identity}")


def _account_query(table: Table) -> Select:
    columns = table.c
    if table is pending_users_table:
        return select(columns.id, columns.email, columns.personnummer, columns.activation_generation)
    if table is users_table:
        return select(columns.id, columns.email, columns.personnummer)
    return select(columns.id, columns.email, columns.created_at)


def _insert_job(
    conn: Connection,
    kind: str,
    object_id: int,
    key: str,
    *,
    account: Row | None = None,
    link_generation: str | None = None,
) -> int:
    operation_key = hash_value(f"outbound-mail:{kind}:{object_id}:{key}")
    upsert = postgresql_insert if conn.dialect.name == "postgresql" else sqlite_insert
    job_id = conn.scalar(
        upsert(mail_deliveries_table)
        .values(
            kind=kind,
            object_id=object_id,
            operation_key=operation_key,
            account_id=account.id if account is not None else None,
            account_binding=(
                _binding(account, ACCOUNT_KINDS[kind]) if account is not None else link_generation
            ),
            state="queued",
            attempts=0,
        )
        .on_conflict_do_nothing(index_elements=[delivery.operation_key])
        .returning(delivery.id)
    )
    if job_id is not None:
        return job_id
    return conn.execute(
        select(delivery.id).where(delivery.operation_key == operation_key)
    ).scalar_one()


def queue_application_mail(
    conn: Connection,
    application_id: int,
    *,
    activated_account_needed: bool = False,
) -> int | None:
    """Reserve the one decision message, inside the transaction that records the decision."""
    app = application_requests_table.c
    application = conn.execute(
        select(app.status, app.account_type, app.email, app.personnummer_hash).where(
            app.id == application_id
        )
    ).one()
    if application.status == "rejected":
        return _insert_job(conn, "application_rejected", application_id, "decision")
    if application.status != "approved":
        raise ValueError("Ansökan har inget sparat beslut.")
    if application.account_type == "standard":
        if not activated_account_needed:
            return None
        kind = "application_private_activation"
        account_where = pending_users_table.c.personnummer == application.personnummer_hash
    else:
        table = pending_supervisors_table if activated_account_needed else supervisors_table
        kind = (
            COMPANY_APPLICATION_ACTIVATION
            if activated_account_needed
            else COMPANY_APPLICATION_RESET
        )
        account_where = table.c.email.in_(email_lookup_values(application.email))
    account = conn.execute(_account_query(ACCOUNT_KINDS[kind]).where(account_where)).one_or_none()
    if account is None:
        raise ValueError("Ansökans konto saknas.")
    if kind == "application_private_activation" and has_internal_activation(
        conn, account.personnummer
    ):
        return None
    return _insert_job(conn, kind, application_id, "decision", account=account)


def queue_application_received_mail(conn: Connection, application_id: int) -> int:
    return _insert_job(conn, "application_received", application_id, "submitted")


def queue_organization_link_mail(conn: Connection, request_id: int, *, approved: bool) -> int:
    status = "approved" if approved else "rejected"
    requests = organization_link_requests_table.c
    # Äldre ärenden får sin generation vid beslutet. Samma beslut behåller sin nyckel.
    generation = conn.scalar(
        update(organization_link_requests_table)
        .where(requests.id == request_id, requests.status == status)
        .values(
            request_generation=func.coalesce(requests.request_generation, uuid4().hex),
            updated_at=requests.updated_at,
        )
        .returning(requests.request_generation)
    )
    if not generation:
        raise ValueError("Kopplingsärendet saknar ett motsvarande beslut.")
    return _insert_job(
        conn, f"organization_link_{status}", request_id, f"decision:{generation}",
        link_generation=generation,
    )


def retarget_failed_private_activation(
    conn: Connection, account_id: int, identity: str, old_generation: str | None, generation: str,
) -> None:
    # Ett definitivt uteblivet utskick kan återförsökas med den nya länken.
    old_binding = _person_binding(pending_users_table, account_id, identity, old_generation)
    conn.execute(
        update(mail_deliveries_table)
        .where(
            delivery.kind.in_(("private_activation", "application_private_activation")),
            delivery.account_id == account_id,
            delivery.account_binding == old_binding,
            delivery.state.in_(("failed", "disabled")),
            delivery.attempts < MAX_ATTEMPTS,
        )
        .values(account_binding=_person_binding(pending_users_table, account_id, identity, generation))
    )


def record_registration_activation(conn: Connection, account_id: int, *, sent: bool) -> None:
    pending = pending_users_table.c
    account = conn.execute(
        _account_query(pending_users_table).where(pending.id == account_id)
    ).one()
    job_id = _insert_job(conn, REGISTRATION_ACTIVATION, account_id, uuid4().hex, account=account)
    conn.execute(
        update(mail_deliveries_table)
        .where(delivery.id == job_id, delivery.state == "queued")
        .values(state="accepted" if sent else "disabled", attempts=1, last_attempt_at=func.now())
    )


def queue_account_mail(conn: Connection, kind: str, account_id: int, *, request_key: str) -> int:
    """Reserve a confirmed send or reuse the pending account's activation job."""
    if (
        kind.startswith("application_")
        or kind == REGISTRATION_ACTIVATION
        or kind not in ACCOUNT_KINDS
    ):
        raise ValueError("Ogiltig typ av kontoutskick.")
    if not request_key or len(request_key) > 128:
        raise ValueError("Utskicket saknar giltig bekräftelse.")
    table = ACCOUNT_KINDS[kind]
    account = conn.execute(_account_query(table).where(table.c.id == account_id)).one_or_none()
    if account is None:
        raise ValueError("Kontot finns inte längre.")
    if kind == "private_activation":
        if has_internal_activation(conn, account.personnummer):
            raise ValueError("Använd aktiveringskön för det väntande privatkontot.")
        binding = _binding(account, table)
        existing_job = conn.scalar(
            select(delivery.id)
            .where(
                delivery.kind.in_(("private_activation", "application_private_activation")),
                delivery.account_id == account_id,
                delivery.account_binding == binding,
                delivery.state != "obsolete",
            )
            # Ett äldre möjligt eller bekräftat utskick får inte döljas av ett köat jobb.
            .order_by(
                delivery.state.in_(("accepted", "running", "uncertain")).desc(),
                delivery.attempts.desc(),
                delivery.id.desc(),
            )
            .limit(1)
        )
        if existing_job is not None:
            return existing_job
        # Intygsuppladdning och personvyn delar den unika nyckeln för en ny aktivering.
        request_key = f"pending-account:{binding}"
    return _insert_job(conn, kind, account_id, request_key, account=account)


def _validate_company_application(
    conn: Connection, application: Row, account: Row, email: str,
    *, needs_active_access: bool,
) -> None:
    references = email_lookup_values(email)
    login = company_users_table.c
    company = companies_table.c
    linked_logins = conn.execute(
        select(login.email, company.orgnr, company.id)
        .join(companies_table, login.company_id == company.id)
        .where(
            login.created_via_application_id == application.id,
            login.role == "foretagskonto",
        )
        .limit(2)
    ).all()
    if (
        application.account_type != "foretagskonto"
        or application.email not in references
        or account.email not in references
        or len(linked_logins) != 1
        or linked_logins[0].email not in references
        or linked_logins[0].orgnr != application.orgnr_normalized
    ):
        raise UnavailableTarget("object_changed")
    if needs_active_access:
        company_id = linked_logins[0].id
        selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
        if selected is None or selected.email_reference != account.email:
            raise UnavailableTarget("object_changed")


def _admin_approval_email(conn: Connection, request: Row, company_id: int) -> str | None:
    from services.admin_work_companies import _LINK_APPROVED, link_history

    login = company_users_table.c
    event = link_history.c
    emails = conn.scalars(
        select(login.email)
        .join(link_history, event.login_id == login.id)
        .where(
            login.company_id == company_id,
            login.role == "foretagskonto",
            event.company_id == company_id,
            event.source == "person",
            event.request_id == request.id,
            event.action == _LINK_APPROVED,
            event.created_at == request.handled_at,
        )
        .limit(2)
    ).all()
    return emails[0] if len(emails) == 1 else None


def _validate_approved_link(conn: Connection, request: Row, company: Row | None) -> None:
    if company is None:
        raise UnavailableTarget("object_changed")
    reference = request.handled_by_supervisor_email or _admin_approval_email(
        conn, request, company.id,
    )
    if not reference:
        raise UnavailableTarget("object_changed")
    try:
        submitted_reference = normalize_email_reference(reference)
    except ValueError as exc:
        raise UnavailableTarget("object_changed") from exc
    portal = organization_supervisor_portal(conn, company.id, submitted_reference)
    if portal is None:
        raise UnavailableTarget("object_changed")
    _, readable_references = portal
    links = supervisor_connections_table.c
    if conn.scalar(
        select(links.id)
        .where(
            links.supervisor_email.in_(readable_references),
            links.user_personnummer == request.user_personnummer,
        )
        .limit(1)
    ) is None:
        raise UnavailableTarget("object_changed")


def _application_query() -> Select:
    app = application_requests_table.c
    return select(
        app.id, app.email, app.status, app.account_type, app.company_name,
        app.decision_reason, app.orgnr_normalized,
    )


@dataclass(frozen=True)
class _HistoryTargets:
    applications: dict[int, Row]
    accounts: dict[tuple[Table, int], Row]


def _history_targets(conn: Connection, rows: Sequence[Row]) -> _HistoryTargets:
    # Läs bara underlaget för aktuell sida. Återförsök och leverans läser alltid på nytt.
    application_ids = {row.object_id for row in rows if row.kind.startswith("application_")}
    applications = {}
    if application_ids:
        query = _application_query().where(application_requests_table.c.id.in_(application_ids))
        applications = {app.id: app for app in conn.execute(query)}
    account_ids: dict[Table, set[int]] = {}
    for row in rows:
        table = ACCOUNT_KINDS.get(row.kind)
        if table is not None and row.account_id is not None:
            account_ids.setdefault(table, set()).add(row.account_id)
    accounts = {}
    for table, ids in account_ids.items():
        query = _account_query(table).where(table.c.id.in_(ids))
        if table is pending_users_table:
            # Interna aktiveringsjobb hanteras uteslutande i den separata kön.
            internal = internal_activations_table.c
            internal_job = select(internal.id).where(internal.pending_user_id == table.c.id)
            query = query.where(~internal_job.exists())
        for account in conn.execute(query):
            accounts[table, account.id] = account
    return _HistoryTargets(applications, accounts)


def _resolve_target(
    conn: Connection, row: Row, *, history: _HistoryTargets | None = None,
) -> Target:
    application = None
    if row.kind.startswith("application_"):
        if history is None:
            application = conn.execute(
                _application_query().where(application_requests_table.c.id == row.object_id)
            ).one_or_none()
        else:
            application = history.applications.get(row.object_id)
        if application is None:
            raise UnavailableTarget("object_changed")
        if row.kind == "application_received":
            if application.status != "pending":
                raise UnavailableTarget("object_changed")
            return Target(_address(email_service.SUPPORT_EMAIL), context=application.account_type)
        if row.kind == "application_rejected" and application.status == "rejected":
            return Target(
                _address(application.email),
                company_name=application.company_name,
                context=application.decision_reason,
            )
        if application.status != "approved":
            raise UnavailableTarget("object_changed")

    if row.kind.startswith("organization_link_"):
        requests = organization_link_requests_table.c
        org_request = conn.execute(
            select(
                requests.id,
                requests.request_generation,
                requests.status,
                requests.user_email,
                requests.user_personnummer,
                requests.orgnr_normalized,
                requests.handled_by_supervisor_email,
                requests.handled_at,
            ).where(requests.id == row.object_id)
        ).one_or_none()
        if (
            org_request is None
            or row.kind != f"organization_link_{org_request.status}"
            or not org_request.request_generation
            or row.account_binding != org_request.request_generation
        ):
            raise UnavailableTarget("object_changed")
        company = conn.execute(
            select(companies_table.c.id, companies_table.c.name).where(
                companies_table.c.orgnr == org_request.orgnr_normalized
            )
        ).one_or_none()
        if org_request.status == "approved":
            _validate_approved_link(conn, org_request, company)
        reference = conn.scalar(
            select(users_table.c.email).where(
                users_table.c.personnummer == org_request.user_personnummer
            )
        )
        if reference is None:
            reference = conn.scalar(
                select(pending_users_table.c.email).where(
                    pending_users_table.c.personnummer == org_request.user_personnummer
                )
            )
        if reference is None:
            raise UnavailableTarget("object_changed")
        name = company.name if company is not None else None
        email = _resolve_account_email(reference, org_request.user_email)
        return Target(
            email, company_name=name or f"organisationsnummer {org_request.orgnr_normalized}"
        )

    table = ACCOUNT_KINDS.get(row.kind)
    if table is None:
        raise UnavailableTarget("object_changed")
    if history is None:
        account = conn.execute(_account_query(table).where(table.c.id == row.account_id)).one_or_none()
    else:
        account = history.accounts.get((table, row.account_id))
    if account is None or _binding(account, table) != row.account_binding:
        raise UnavailableTarget("object_changed")
    identity = account.personnummer if table is pending_users_table else None
    if history is None and identity and has_internal_activation(conn, identity):
        raise UnavailableTarget("object_changed")
    email = _resolve_account_email(
        account.email, application.email if application is not None else None
    )
    if application is not None and row.kind in _COMPANY_APPLICATION_KINDS:
        _validate_company_application(
            conn, application, account, email,
            needs_active_access=row.kind == COMPANY_APPLICATION_RESET,
        )
    return Target(
        email,
        identity=identity,
        activation_generation=account.activation_generation if identity is not None else None,
    )


def _resolve_account_email(reference: str | None, secondary: str | None) -> str:
    try:
        return _address(reference)
    except UnavailableTarget:
        candidate = _address(secondary)
        if reference in email_lookup_values(candidate):
            return candidate
        raise


def _send(row: Row, target: Target, link: str | None) -> bool:
    if row.kind.endswith("_activation") and link:
        return email_service.send_creation_email(target.email, link)
    if row.kind.endswith("_reset") and link:
        return email_service.send_password_reset_email(target.email, link)
    if row.kind == "application_rejected":
        return email_service.send_application_rejection_email(
            target.email,
            target.company_name or "standardkontot",
            target.context or "Ingen motivering angiven.",
        )
    if row.kind == "application_received":
        return email_service.new_application_email_to_support(account_type=target.context or "")
    if row.kind == "organization_link_approved":
        return email_service.send_organization_link_approved_email(
            target.email, target.company_name or ""
        )
    if row.kind == "organization_link_rejected":
        return email_service.send_organization_link_rejected_email(
            target.email, target.company_name or ""
        )
    raise ValueError("Ogiltig typ av kontoutskick.")


def _prepare_link(
    conn: Connection, row: Row, target: Target, url: Callable[..., str]
) -> str | None:
    if target.identity is not None:
        if target.activation_generation is not None:
            token = sign_private_activation(target.identity, target.activation_generation)
            return url("create_user", pnr_hash=target.identity, activation_token=token)
        return url("create_user", pnr_hash=target.identity)
    if row.kind.endswith("company_activation"):
        token = pending_supervisor_activation_token(conn, target.email, account_id=row.account_id)
        return url("supervisor_create", activation_token=token)
    if row.kind.endswith("_reset"):
        company = row.kind.endswith("company_reset")
        token = create_account_reset_token(conn, row.account_id, target.email, company=company)
        return url("supervisor_password_reset" if company else "password_reset", token=token)
    return None


def sqlite_company_application_mail_running(
    conn: Connection, references: Sequence[str], *, application_ids: Sequence[int] = (),
) -> bool:
    """Kontrollera anspråket inom SQLite-skrivtransaktionen som ändrar mottagaren."""
    if conn.dialect.name != "sqlite":
        return False
    application = application_requests_table.c
    pending = pending_supervisors_table.c
    active = supervisors_table.c
    return bool(conn.scalar(select(delivery.id).where(
        delivery.kind.in_(_COMPANY_APPLICATION_KINDS),
        delivery.state == "running",
        delivery.last_attempt_at >= datetime.now(timezone.utc) - RUNNING_TIMEOUT,
        or_(
            delivery.object_id.in_(application_ids),
            delivery.object_id.in_(select(application.id).where(application.email.in_(references))),
            (delivery.kind == COMPANY_APPLICATION_ACTIVATION)
            & delivery.account_id.in_(select(pending.id).where(pending.email.in_(references))),
            (delivery.kind == COMPANY_APPLICATION_RESET)
            & delivery.account_id.in_(select(active.id).where(active.email.in_(references))),
        ),
    ).limit(1)))


def _renew_sqlite_company_claim(conn: Connection, row: Row) -> bool:
    now = datetime.now(timezone.utc)
    renewed = conn.execute(
        update(mail_deliveries_table)
        .where(
            delivery.id == row.id,
            delivery.state == "running",
            delivery.attempts == row.attempts + 1,
            delivery.last_attempt_at >= now - RUNNING_TIMEOUT,
        )
        .values(last_attempt_at=now)
    )
    return renewed.rowcount == 1


def _lock_company_application_target(conn: Connection, row: Row) -> None:
    account = ACCOUNT_KINDS[row.kind]
    application = application_requests_table.c
    company = companies_table.c
    login = company_users_table.c
    # Lås bara de rader som verifierar ansökans mottagare. Vänta inte på
    # en påbörjad ändring, eftersom äldre skrivflöden kan ta låsen i annan ordning.
    protected = conn.scalar(
        select(account.c.id)
        .select_from(
            account.join(application_requests_table, application.id == row.object_id)
            .join(company_users_table, login.created_via_application_id == application.id)
            .join(companies_table, login.company_id == company.id)
        )
        .where(
            account.c.id == row.account_id,
            application.status == "approved",
            login.role == "foretagskonto",
            company.orgnr == application.orgnr_normalized,
        )
        .with_for_update(
            of=(account, application_requests_table, company_users_table, companies_table),
            read=True,
            nowait=True,
        )
    )
    if protected is None:
        raise UnavailableTarget("object_changed")


def _send_through_transport(row: Row, target: Target, link: str | None) -> DeliveryResult:
    try:
        sent = _send(row, target, link)
    except email_service.EmailDeliveryError as exc:
        if exc.code in DEFINITE_SMTP_CODES:
            return DeliveryResult("failed", exc.code)
        return DeliveryResult("uncertain", "smtp_osakert")
    except Exception as exc:
        logger.warning("Utfallet för utskick %s är osäkert (%s).", row.id, type(exc).__name__)
        return DeliveryResult("uncertain", "smtp_osakert")
    return DeliveryResult("disabled" if sent is False else "accepted")


def _send_claimed(
    row: Row,
    url: Callable[..., str],
    expected_recipient: str | None,
    key: bytes | None,
) -> DeliveryResult:
    try:
        with get_engine().begin() as conn:
            target = _resolve_target(conn, row)
            if expected_recipient and key and expected_recipient != _recipient_version(target, key):
                return DeliveryResult("changed", "selection_changed")
            if email_service.email_delivery_mode(target.email) == "disabled":
                return DeliveryResult("disabled")
            link = _prepare_link(conn, row, target, url)
    except UnavailableTarget as exc:
        state = "failed" if str(exc) == "recipient_missing" else "obsolete"
        return DeliveryResult(state, str(exc))
    except Exception as exc:
        logger.warning("Kunde inte förbereda utskick %s (%s).", row.id, type(exc).__name__)
        return DeliveryResult("failed", "preparation_failed")

    outcome = None
    try:
        with get_engine().connect() as conn:
            company_application = row.kind in _COMPANY_APPLICATION_KINDS
            locked = company_application and conn.dialect.name == "postgresql"
            if locked:
                _lock_company_application_target(conn, row)
            if company_application and conn.dialect.name == "sqlite":
                # Förnya anspråket under en kort skrivtransaktion. Stäng den före SMTP.
                if not _renew_sqlite_company_claim(conn, row):
                    return DeliveryResult("uncertain", "interrupted")
                conn.commit()
            if _resolve_target(conn, row) != target:
                return DeliveryResult("changed", "selection_changed")
            if locked:
                outcome = _send_through_transport(row, target, link)
    except UnavailableTarget as exc:
        return DeliveryResult("obsolete", str(exc))
    except Exception as exc:
        logger.warning("Kunde inte kontrollera utskick %s (%s).", row.id, type(exc).__name__)
        return outcome if outcome is not None else DeliveryResult("failed", "preparation_failed")

    return outcome if outcome is not None else _send_through_transport(row, target, link)


def _expired(row: Row, now: datetime) -> bool:
    return row.kind.endswith("_reset") and _utc(row.created_at) + RESET_RETRY_PERIOD < now


def _recipient_version(target: Target, key: bytes) -> str:
    destination = target.email
    if target.activation_generation is not None:
        destination = f"{destination}\0{target.activation_generation}"
    return hmac.digest(key, f"mail-preview:{destination}".encode(), "sha256").hex()


def dispatch_mail(
    job_id: int,
    url: Callable[..., str],
    *,
    expected_attempts: int | None = None,
    expected_recipient: str | None = None,
    confirmation_key: bytes | None = None,
) -> DeliveryResult:
    """Claim a job durably before any external send so concurrent requests cannot repeat it."""
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        row = conn.execute(select(mail_deliveries_table).where(delivery.id == job_id)).one_or_none()
        if row is None:
            return DeliveryResult("obsolete", "object_changed")
        if row.kind == REGISTRATION_ACTIVATION:
            return _stored_result(row, now)
        if expected_attempts is None:
            if row.state != "queued":
                return _stored_result(row, now)
        elif (
            not expected_recipient
            or not confirmation_key
            or row.attempts != expected_attempts
            or row.state not in {"queued", "failed", "disabled"}
        ):
            return DeliveryResult("changed", "selection_changed")
        if row.attempts >= MAX_ATTEMPTS:
            return _stored_result(row, now)
        if _expired(row, now):
            return DeliveryResult("obsolete", "reset_expired")
        if expected_recipient and confirmation_key:
            try:
                target = _resolve_target(conn, row)
            except UnavailableTarget:
                return DeliveryResult("changed", "selection_changed")
            if _recipient_version(target, confirmation_key) != expected_recipient:
                return DeliveryResult("changed", "selection_changed")
        claimed = conn.execute(
            update(mail_deliveries_table)
            .where(
                delivery.id == job_id,
                delivery.state == row.state,
                delivery.attempts == row.attempts,
                delivery.account_binding == row.account_binding,
            )
            .values(
                state="running", error_code=None, attempts=row.attempts + 1, last_attempt_at=now
            )
        )
        if claimed.rowcount != 1:
            return DeliveryResult("changed", "selection_changed")

    result = _send_claimed(row, url, expected_recipient, confirmation_key)
    state = "failed" if result.state == "changed" else result.state
    with get_engine().begin() as conn:
        conn.execute(
            update(mail_deliveries_table)
            .where(delivery.id == job_id, delivery.state == "running")
            .values(state=state, error_code=result.error_code)
        )
    return result


def _stored_result(row: Row, now: datetime) -> DeliveryResult:
    if (
        row.state == "running"
        and row.last_attempt_at
        and _utc(row.last_attempt_at) + RUNNING_TIMEOUT < now
    ):
        return DeliveryResult("uncertain", "interrupted")
    if row.state in {"queued", "failed", "disabled"} and _expired(row, now):
        return DeliveryResult("obsolete", "reset_expired")
    return DeliveryResult(row.state, row.error_code)


def _object_label(row: Row) -> str:
    if row.kind.startswith("application_"):
        return f"Ansökan #{row.object_id}"
    if row.kind.startswith("organization_link_"):
        return f"Kopplingsärende #{row.object_id}"
    if row.kind.startswith("private"):
        return f"Privatkonto #{row.object_id}"
    return f"Företagskonto #{row.object_id}"


def _history_item(
    conn: Connection,
    row: Row,
    *,
    confirmation_key: bytes | None = None,
    history: _HistoryTargets | None = None,
) -> dict[str, Any]:
    outcome = _stored_result(row, datetime.now(timezone.utc))
    recipient = None
    version = None
    try:
        target = _resolve_target(conn, row, history=history)
        recipient = mask_recipient(target.email)
        if confirmation_key:
            version = _recipient_version(target, confirmation_key)
    except UnavailableTarget as exc:
        if outcome.state in {"queued", "failed", "disabled"}:
            if str(exc) == "object_changed":
                outcome = DeliveryResult("obsolete", "object_changed")
            elif outcome.error_code is None:
                outcome = DeliveryResult(outcome.state, "recipient_missing")
    error = ERROR_REASONS.get(outcome.error_code or "")
    if outcome.state in {"queued", "failed", "disabled"} and row.attempts >= MAX_ATTEMPTS:
        error = f"{error + ' ' if error else ''}Gränsen på {MAX_ATTEMPTS} försök har nåtts."
    return {
        "id": row.id,
        "kind": row.kind,
        "kind_label": KIND_LABELS[row.kind],
        "object_label": _object_label(row),
        "recipient": recipient,
        "recipient_version": version,
        "created_at": row.created_at,
        "last_attempt_at": row.last_attempt_at,
        "status": outcome.state,
        "status_label": STATUS_LABELS[outcome.state],
        "error": error,
        "attempts": row.attempts,
        "retryable": (
            recipient is not None
            and row.kind != REGISTRATION_ACTIVATION
            and outcome.state in {"queued", "failed", "disabled"}
            and row.attempts < MAX_ATTEMPTS
        ),
    }


def _mail_problem_filter():
    return or_(
        delivery.state.in_(("failed", "uncertain", "disabled")),
        (delivery.state == "running")
        & (delivery.last_attempt_at < datetime.now(timezone.utc) - RUNNING_TIMEOUT),
    )


def mail_problem_count_query() -> Select:
    return select(func.count()).select_from(mail_deliveries_table).where(_mail_problem_filter())


def person_mail_history(
    conn: Connection, account_id: int, identity: str, *, pending: bool, generation: str | None,
) -> list[dict[str, Any]]:
    # Ansökningsmejl har ansökans id som objekt. Knyt alla utskick till samma kontogeneration.
    table = pending_users_table if pending else users_table
    kinds = [kind for kind, account_table in ACCOUNT_KINDS.items() if account_table is table]
    rows = conn.execute(
        select(mail_deliveries_table)
        .where(
            delivery.kind.in_(kinds),
            delivery.account_id == account_id,
            delivery.account_binding == _person_binding(table, account_id, identity, generation),
        )
        .order_by(delivery.id.desc())
        .limit(PAGE_SIZE)
    ).all()
    history = _history_targets(conn, rows)
    return [_history_item(conn, row, history=history) for row in rows]


def list_mail_history(
    *,
    page: int = 1,
    failed_only: bool = False,
    object_id: int | None = None,
    kind: str | None = None,
    account_id: int | None = None,
    scope: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    query = select(mail_deliveries_table)
    if failed_only:
        query = query.where(_mail_problem_filter())
    if object_id is not None:
        query = query.where(delivery.object_id == object_id)
    if kind is not None:
        query = query.where(delivery.kind == kind)
    if scope in {"application", "organization"}:
        query = query.where(delivery.kind.startswith(f"{scope}_", autoescape=True))
    if account_id is not None:
        query = query.where(delivery.account_id == account_id)
    with get_engine().connect() as conn:
        total = conn.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = conn.execute(
            query.order_by(delivery.id.desc())
            .offset((max(page, 1) - 1) * PAGE_SIZE)
            .limit(PAGE_SIZE)
        ).all()
        history = _history_targets(conn, rows)
        return [_history_item(conn, row, history=history) for row in rows], total


def mail_retry_candidates(ids: Sequence[int], *, confirmation_key: bytes) -> list[dict[str, Any]]:
    if len(ids) > MAX_BATCH_SIZE:
        raise ValueError("För många valda utskick.")
    with get_engine().connect() as conn:
        rows = conn.execute(select(mail_deliveries_table).where(delivery.id.in_(ids)))
        items = {
            row.id: _history_item(conn, row, confirmation_key=confirmation_key) for row in rows
        }
    return [items[job_id] for job_id in ids if job_id in items]


# Copyright (c) Liam Suorsa and Mika Suorsa
