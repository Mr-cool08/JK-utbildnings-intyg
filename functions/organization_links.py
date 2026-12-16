from __future__ import annotations

from typing import Any, Callable, TypedDict
from uuid import uuid4

from sqlalchemy import Connection, func, insert, select, update
from sqlalchemy.engine import Row
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from functions.database import (
    companies_table,
    company_users_table,
    get_engine,
    organization_link_requests_table,
    pending_users_table,
    supervisor_connections_table,
    supervisors_table,
    users_table,
)
from functions.hashing import (
    _is_valid_hash,
    email_lookup_values,
    hash_value,
    normalize_email,
    normalize_email_reference,
    normalize_personnummer,
    validate_orgnr,
)
from functions.logging import configure_module_logger, mask_hash
from functions.private_account_lock import lock_private_account_writes, private_email_collision
from functions.supervisors import get_company_portal_logins, portal_access_references


logger = configure_module_logger(__name__)


class _OrganizationLinkDecisionFields(TypedDict):
    id: str
    orgnr_normalized: str
    user_personnummer: str
    user_name: str
    user_email: str


class OrganizationLinkDecision(_OrganizationLinkDecisionFields, total=False):
    mail_id: int


def _lock_organization(conn: Connection, orgnr: str) -> int | None:
    if conn.dialect.name == "sqlite":
        conn.exec_driver_sql("BEGIN IMMEDIATE")
    return conn.scalar(
        select(companies_table.c.id)
        .where(companies_table.c.orgnr == orgnr)
        .with_for_update()
    )


def organization_supervisor_portal(
    conn: Connection,
    company_id: int,
    submitted_reference: str,
    supervisor_id: int | None = None,
    supervisor_password_hash: str | None = None,
    *,
    lock: bool = False,
) -> tuple[str, tuple[str, ...]] | None:
    """Return the selected active portal login and its readable references."""
    selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
    if selected is None:
        return None
    active_reference = selected.email_reference
    claimed_references = portal_access_references(
        conn, active_reference, company_id=company_id,
        related_aliases=(submitted_reference,), lock=lock,
    )
    if active_reference not in claimed_references or submitted_reference not in claimed_references:
        return None
    active = select(supervisors_table.c.id).where(supervisors_table.c.email == active_reference)
    if supervisor_id is not None:
        active = active.where(supervisors_table.c.id == supervisor_id)
    if supervisor_password_hash is not None:
        active = active.where(supervisors_table.c.password == supervisor_password_hash)
    if lock:
        active = active.with_for_update()
    if conn.scalar(active) is None:
        return None
    readable_references = tuple(
        reference for reference in selected.access_references if reference in claimed_references
    )
    return active_reference, readable_references


def _decision_result(
    conn: Connection,
    request: Row[Any],
    *,
    approved: bool,
    queue_mail: Callable[..., int | None] | None,
) -> OrganizationLinkDecision:
    result: OrganizationLinkDecision = {
        "id": str(request.id),
        "orgnr_normalized": request.orgnr_normalized,
        "user_personnummer": request.user_personnummer,
        "user_name": request.user_name,
        "user_email": request.user_email,
    }
    if queue_mail is not None:
        mail_id = queue_mail(conn, request.id, approved=approved)
        if mail_id is not None:
            result["mail_id"] = mail_id
    return result


class StandardAccountConflict(ValueError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def insert_pending_standard_account(
    conn: Connection,
    *,
    name: str,
    email: str,
    personnummer_hash: str,
    orgnr: str = "",
) -> Row[Any]:
    # Kontrollera båda registren under samma lås som används vid kontoändringar.
    lock_private_account_writes(conn, personnummer_hash, emails=(email,))
    accounts = (users_table, pending_users_table)
    for table in accounts:
        identity = select(table.c.id).where(table.c.personnummer == personnummer_hash)
        if conn.scalar(identity) is not None:
            raise StandardAccountConflict(
                "personnummer", "Det finns redan ett privatkonto med detta personnummer."
            )
    email_values = email_lookup_values(email)
    for table in accounts:
        collision = private_email_collision(conn, table.c.email, email_values)
        if conn.scalar(select(table.c.id).where(collision).limit(1)) is not None:
            raise StandardAccountConflict(
                "email", "E-postadressen används redan för ett befintligt konto."
            )
    return conn.execute(
        insert(pending_users_table)
        .values(
            username=name,
            email=email,
            personnummer=personnummer_hash,
            orgnr_normalized=orgnr,
        )
        .returning(pending_users_table.c.id, pending_users_table.c.activation_generation)
    ).one()


def register_standard_account(
    name: str,
    email: str,
    personnummer: str,
    orgnr: str | None = None,
    *,
    before_commit: Callable[[dict[str, Any]], bool | None] | None = None,
) -> dict[str, Any]:
    # Skapa ett väntande privatkonto och registrera eventuell org-förfrågan.
    cleaned_name = (name or "").strip()
    if not cleaned_name:
        raise ValueError("Namn saknas. Ange ditt fullständiga namn.")

    normalized_email = normalize_email(email)
    normalized_personnummer = normalize_personnummer(personnummer)
    normalized_orgnr = validate_orgnr(orgnr) if (orgnr or "").strip() else ""
    personnummer_hash = hash_value(normalized_personnummer)

    result: dict[str, Any] = {}

    with get_engine().begin() as conn:
        # Serialisera även med konton som skapas samtidigt i adminpanelen.
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            created = insert_pending_standard_account(
                conn,
                name=cleaned_name,
                email=normalized_email,
                personnummer_hash=personnummer_hash,
                orgnr=normalized_orgnr,
            )
        except IntegrityError as exc:
            raise ValueError("Kontot kunde inte skapas just nu. Försök igen senare.") from exc

        if normalized_orgnr:
            organization_request_identity = {
                "orgnr_normalized": normalized_orgnr,
                "user_personnummer": personnummer_hash,
            }
            organization_request_updates = {
                # Samma rad kan få en ny ansökan efter ett tidigare avslag.
                "request_generation": uuid4().hex,
                "user_name": cleaned_name,
                "user_email": normalized_email,
                "status": "pending",
                "handled_by_supervisor_email": None,
                "handled_at": None,
            }
            organization_request_insert_values = {
                **organization_request_identity,
                **organization_request_updates,
                "created_at": func.now(),
                "updated_at": func.now(),
            }
            try:
                with conn.begin_nested():
                    conn.execute(
                        insert(organization_link_requests_table).values(
                            **organization_request_insert_values
                        )
                    )
            except IntegrityError:
                update_result = conn.execute(
                    update(organization_link_requests_table)
                    .where(
                        organization_link_requests_table.c.orgnr_normalized == normalized_orgnr,
                        organization_link_requests_table.c.user_personnummer
                        == personnummer_hash,
                    )
                    .values(**organization_request_updates)
                )
                if update_result.rowcount == 0:
                    raise

        result = {
            "email": normalized_email,
            "personnummer_hash": personnummer_hash,
            "orgnr_normalized": normalized_orgnr,
            "organization_request_created": bool(normalized_orgnr),
        }
        if before_commit is not None:
            sent = before_commit({**result, "activation_generation": created.activation_generation})
            if isinstance(sent, bool):
                from functions.outbound_mail import record_registration_activation

                try:
                    with conn.begin_nested():
                        record_registration_activation(
                            conn, created.id, sent=sent,
                        )
                except SQLAlchemyError as exc:
                    logger.warning(
                        "Utskickshistoriken för registreringen kunde inte sparas (%s).",
                        type(exc).__name__,
                    )

    logger.info("Registrerade väntande privatkonto %s", mask_hash(personnummer_hash))
    return result


def get_public_organization_overview(orgnr: str) -> dict[str, Any]:
    # Returnera publik översikt för organisationsnummer.
    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().connect() as conn:
        user_count = conn.execute(
            select(func.count()).select_from(users_table).where(
                users_table.c.orgnr_normalized == normalized_orgnr
            )
        ).scalar_one()

        company_row = conn.execute(
            select(companies_table.c.name)
            .select_from(
                companies_table.join(
                    company_users_table,
                    company_users_table.c.company_id == companies_table.c.id,
                )
            )
            .where(
                companies_table.c.orgnr == normalized_orgnr,
                company_users_table.c.role == "foretagskonto",
            )
            .order_by(companies_table.c.updated_at.desc(), companies_table.c.id.desc())
        ).first()

    return {
        "orgnr": normalized_orgnr,
        "user_count": int(user_count or 0),
        "company_name": company_row.name if company_row else None,
    }


def list_pending_organization_link_requests(orgnr: str) -> list[dict[str, str]]:
    # Lista väntande org-förfrågningar för ett organisationsnummer.
    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().connect() as conn:
        rows = conn.execute(
            select(
                organization_link_requests_table.c.id,
                organization_link_requests_table.c.user_personnummer,
                organization_link_requests_table.c.user_name,
                organization_link_requests_table.c.user_email,
                organization_link_requests_table.c.created_at,
                users_table.c.id.label("active_user_id"),
                pending_users_table.c.id.label("pending_user_id"),
            )
            .select_from(
                organization_link_requests_table.outerjoin(
                    users_table,
                    organization_link_requests_table.c.user_personnummer == users_table.c.personnummer,
                ).outerjoin(
                    pending_users_table,
                    organization_link_requests_table.c.user_personnummer
                    == pending_users_table.c.personnummer,
                )
            )
            .where(
                organization_link_requests_table.c.orgnr_normalized == normalized_orgnr,
                organization_link_requests_table.c.status == "pending",
            )
            .order_by(organization_link_requests_table.c.created_at.asc())
        ).fetchall()

    requests: list[dict[str, str]] = []
    for row in rows:
        account_status = "missing"
        if row.active_user_id is not None:
            account_status = "active"
        elif row.pending_user_id is not None:
            account_status = "pending"
        requests.append(
            {
                "id": str(row.id),
                "user_personnummer": row.user_personnummer,
                "user_name": row.user_name,
                "user_email": row.user_email,
                "account_status": account_status,
            }
        )
    return requests


def approve_organization_link_request(
    request_id: int,
    supervisor_email_hash: str,
    orgnr: str,
    *,
    supervisor_id: int | None = None,
    supervisor_password_hash: str | None = None,
    queue_mail: Callable[..., int | None] | None = None,
) -> tuple[bool, OrganizationLinkDecision | None, str]:
    # Godkänn en org-förfrågan och skapa kopplingen direkt.
    try:
        supervisor_email_reference = normalize_email_reference(supervisor_email_hash)
    except ValueError:
        return False, None, "invalid_supervisor"

    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().begin() as conn:
        company_id = _lock_organization(conn, normalized_orgnr)
        if company_id is None:
            return False, None, "invalid_supervisor"
        request_scope = (
            organization_link_requests_table.c.id == request_id,
            organization_link_requests_table.c.orgnr_normalized == normalized_orgnr,
        )
        personnummer = conn.scalar(
            select(organization_link_requests_table.c.user_personnummer).where(*request_scope)
        )
        # Företag, privat identitet och företagsinloggning låses i samma
        # ordning som vid administrativ handläggning av en koppling.
        if personnummer is not None:
            lock_private_account_writes(conn, personnummer)
        portal = organization_supervisor_portal(
            conn, company_id, supervisor_email_reference, supervisor_id, supervisor_password_hash,
            lock=True,
        )
        if portal is None:
            return False, None, "invalid_supervisor"
        active_reference, readable_references = portal
        if personnummer is None:
            return False, None, "missing_request"
        request_row = conn.execute(
            select(
                organization_link_requests_table.c.id,
                organization_link_requests_table.c.orgnr_normalized,
                organization_link_requests_table.c.user_personnummer,
                organization_link_requests_table.c.user_name,
                organization_link_requests_table.c.user_email,
                organization_link_requests_table.c.status,
            ).where(
                *request_scope,
                organization_link_requests_table.c.user_personnummer == personnummer,
            )
        ).first()
        if not request_row:
            return False, None, "missing_request"
        if request_row.status != "pending":
            return False, None, "handled_request"
        accounts = conn.scalars(
            select(users_table.c.id)
            .where(users_table.c.personnummer == request_row.user_personnummer)
            .union_all(
                select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == request_row.user_personnummer
                )
            )
        ).all()
        if len(accounts) != 1:
            return False, None, "missing_user"

        handled = conn.execute(
            update(organization_link_requests_table)
            .where(
                organization_link_requests_table.c.id == request_row.id,
                organization_link_requests_table.c.status == "pending",
            )
            .values(
                status="approved",
                handled_by_supervisor_email=active_reference,
                handled_at=func.now(),
            )
        )
        if handled.rowcount != 1:
            return False, None, "handled_request"

        existing_connection = conn.execute(
            select(supervisor_connections_table.c.id).where(
                supervisor_connections_table.c.supervisor_email.in_(readable_references),
                supervisor_connections_table.c.user_personnummer == request_row.user_personnummer,
            )
        ).first()
        if not existing_connection:
            conn.execute(
                insert(supervisor_connections_table).values(
                    supervisor_email=active_reference,
                    user_personnummer=request_row.user_personnummer,
                    created_at=func.now(),
                )
            )

        result = _decision_result(conn, request_row, approved=True, queue_mail=queue_mail)
        return True, result, "approved"


def reject_organization_link_request(
    request_id: int,
    supervisor_email_hash: str,
    orgnr: str,
    *,
    supervisor_id: int | None = None,
    supervisor_password_hash: str | None = None,
    queue_mail: Callable[..., int | None] | None = None,
) -> tuple[bool, OrganizationLinkDecision | None, str]:
    # Avslå en org-förfrågan.
    try:
        supervisor_email_reference = normalize_email_reference(supervisor_email_hash)
    except ValueError:
        return False, None, "invalid_supervisor"

    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().begin() as conn:
        company_id = _lock_organization(conn, normalized_orgnr)
        if company_id is None:
            return False, None, "invalid_supervisor"
        portal = organization_supervisor_portal(
            conn, company_id, supervisor_email_reference, supervisor_id, supervisor_password_hash,
            lock=True,
        )
        if portal is None:
            return False, None, "invalid_supervisor"
        active_reference, _ = portal
        request_row = conn.execute(
            select(
                organization_link_requests_table.c.id,
                organization_link_requests_table.c.orgnr_normalized,
                organization_link_requests_table.c.user_personnummer,
                organization_link_requests_table.c.user_name,
                organization_link_requests_table.c.user_email,
                organization_link_requests_table.c.status,
            ).where(
                organization_link_requests_table.c.id == request_id,
                organization_link_requests_table.c.orgnr_normalized == normalized_orgnr,
            )
        ).first()
        if not request_row:
            return False, None, "missing_request"
        if request_row.status != "pending":
            return False, None, "handled_request"

        handled = conn.execute(
            update(organization_link_requests_table)
            .where(
                organization_link_requests_table.c.id == request_row.id,
                organization_link_requests_table.c.status == "pending",
            )
            .values(
                status="rejected",
                handled_by_supervisor_email=active_reference,
                handled_at=func.now(),
            )
        )
        if handled.rowcount != 1:
            return False, None, "handled_request"

        result = _decision_result(conn, request_row, approved=False, queue_mail=queue_mail)
        return True, result, "rejected"


def delete_organization_link_requests_for_user(personnummer_hash: str) -> int:
    # Ta bort org-förfrågningar för ett privatkonto.
    if not _is_valid_hash(personnummer_hash):
        return 0
    with get_engine().begin() as conn:
        result = conn.execute(
            organization_link_requests_table.delete().where(
                organization_link_requests_table.c.user_personnummer == personnummer_hash
            )
        )
    return result.rowcount or 0


def update_organization_request_contact_details(
    personnummer_hash: str,
    user_name: str,
    user_email: str,
    conn: Connection | None = None,
) -> int:
    # Uppdatera namn och e-post i öppna org-förfrågningar för användaren.
    if not _is_valid_hash(personnummer_hash):
        return 0
    normalized_email = normalize_email(user_email)
    statement = (
        update(organization_link_requests_table)
        .where(
            organization_link_requests_table.c.user_personnummer == personnummer_hash,
            organization_link_requests_table.c.status == "pending",
        )
        .values(user_name=user_name, user_email=normalized_email)
    )
    if conn is not None:
        result = conn.execute(statement)
        return result.rowcount or 0
    with get_engine().begin() as transaction_conn:
        result = transaction_conn.execute(statement)
    return result.rowcount or 0


def get_account_orgnr(personnummer_hash: str) -> str:
    # Hämta registrerat organisationsnummer för ett privatkonto.
    if not _is_valid_hash(personnummer_hash):
        return ""

    with get_engine().connect() as conn:
        active_row = conn.execute(
            select(users_table.c.orgnr_normalized).where(
                users_table.c.personnummer == personnummer_hash
            )
        ).first()
        if active_row and active_row.orgnr_normalized:
            return active_row.orgnr_normalized

        pending_row = conn.execute(
            select(pending_users_table.c.orgnr_normalized).where(
                pending_users_table.c.personnummer == personnummer_hash
            )
        ).first()
        if pending_row and pending_row.orgnr_normalized:
            return pending_row.orgnr_normalized

    return ""


# Copyright (c) Liam Suorsa and Mika Suorsa
