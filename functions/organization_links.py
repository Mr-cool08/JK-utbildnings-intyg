from __future__ import annotations

import logging
import os
from typing import Any, Callable

from sqlalchemy import Connection, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from functions.companies import lock_supervisor_account_writes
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
from functions.private_account_lock import lock_private_account_writes
from functions.requests import as_bool


logger = configure_module_logger(__name__)
DEV_MODE = as_bool(os.getenv("DEV_MODE"))
if DEV_MODE:
    logger.setLevel(logging.DEBUG)


def _email_reference_values(value: str) -> tuple[str, ...]:
    reference = normalize_email_reference(value)
    if _is_valid_hash(reference):
        return (reference,)
    return email_lookup_values(reference)


def _supervisor_can_handle_organization(conn: Connection, email: str, orgnr: str) -> bool:
    lock_supervisor_account_writes(conn, email)
    references = set(_email_reference_values(email))
    active = conn.scalar(select(supervisors_table.c.id).where(
        supervisors_table.c.email.in_(references), supervisors_table.c.blocked.is_(False),
    ))
    if active is None:
        return False
    company_emails = conn.scalars(select(company_users_table.c.email).join(
        companies_table, company_users_table.c.company_id == companies_table.c.id,
    ).where(companies_table.c.orgnr == orgnr, company_users_table.c.role == "foretagskonto"))
    for company_email in company_emails:
        try:
            aliases = _email_reference_values(company_email)
        except ValueError:
            continue
        if references.intersection(aliases):
            return True
    return False


def register_standard_account(
    name: str,
    email: str,
    personnummer: str,
    orgnr: str | None = None,
    *,
    before_commit: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    # Skapa ett väntande privatkonto och registrera eventuell org-förfrågan.
    cleaned_name = (name or "").strip()
    if not cleaned_name:
        raise ValueError("Namn saknas. Ange ditt fullständiga namn.")

    normalized_email = normalize_email(email)
    normalized_personnummer = normalize_personnummer(personnummer)
    normalized_orgnr = validate_orgnr(orgnr) if (orgnr or "").strip() else ""
    email_values = email_lookup_values(normalized_email)
    personnummer_hash = hash_value(normalized_personnummer)

    result: dict[str, Any] = {}

    with get_engine().begin() as conn:
        lock_private_account_writes(conn, personnummer_hash, emails=(normalized_email,))
        existing_user_by_personnummer = conn.execute(
            select(users_table.c.id).where(users_table.c.personnummer == personnummer_hash)
        ).first()
        existing_pending_by_personnummer = conn.execute(
            select(pending_users_table.c.id).where(
                pending_users_table.c.personnummer == personnummer_hash
            )
        ).first()
        if existing_user_by_personnummer or existing_pending_by_personnummer:
            raise ValueError("Det finns redan ett privatkonto med detta personnummer.")

        existing_user_by_email = conn.execute(
            select(users_table.c.id).where(users_table.c.email.in_(email_values))
        ).first()
        existing_pending_by_email = conn.execute(
            select(pending_users_table.c.id).where(pending_users_table.c.email.in_(email_values))
        ).first()
        if existing_user_by_email or existing_pending_by_email:
            raise ValueError("E-postadressen används redan för ett befintligt konto.")

        try:
            conn.execute(
                insert(pending_users_table).values(
                    username=cleaned_name,
                    email=normalized_email,
                    personnummer=personnummer_hash,
                    orgnr_normalized=normalized_orgnr,
                )
            )
        except IntegrityError as exc:
            raise ValueError("Kontot kunde inte skapas just nu. Försök igen senare.") from exc

        if normalized_orgnr:
            organization_request_identity = {
                "orgnr_normalized": normalized_orgnr,
                "user_personnummer": personnummer_hash,
            }
            organization_request_updates = {
                "user_name": cleaned_name,
                "user_email": normalized_email,
                "status": "pending",
                "handled_by_supervisor_email": None,
                "handled_by_admin": None,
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
            before_commit(result)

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
    require_current_membership: bool = False,
) -> tuple[bool, dict[str, str] | None, str]:
    # Godkänn en org-förfrågan och skapa kopplingen direkt.
    try:
        supervisor_email_reference = normalize_email_reference(supervisor_email_hash)
        supervisor_email_values = _email_reference_values(supervisor_email_reference)
    except ValueError:
        return False, None, "invalid_supervisor"

    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().begin() as conn:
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
        lock_private_account_writes(conn, request_row.user_personnummer)
        if require_current_membership and not _supervisor_can_handle_organization(
            conn, supervisor_email_reference, normalized_orgnr
        ):
            return False, None, "invalid_supervisor"
        account_exists = conn.execute(
            select(users_table.c.id)
            .where(users_table.c.personnummer == request_row.user_personnummer)
            .union_all(
                select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == request_row.user_personnummer
                )
            )
        ).first()
        if not account_exists:
            return False, None, "missing_user"

        decision = conn.execute(
            update(organization_link_requests_table)
            .where(
                organization_link_requests_table.c.id == request_row.id,
                organization_link_requests_table.c.status == "pending",
            )
            .values(
                status="approved",
                handled_by_supervisor_email=supervisor_email_reference,
                handled_at=func.now(),
            )
        )
        if not decision.rowcount:
            return False, None, "handled_request"
        existing_connection = conn.execute(
            select(supervisor_connections_table.c.id).where(
                supervisor_connections_table.c.supervisor_email.in_(supervisor_email_values),
                supervisor_connections_table.c.user_personnummer == request_row.user_personnummer,
            )
        ).first()
        if not existing_connection:
            conn.execute(
                insert(supervisor_connections_table).values(
                    supervisor_email=supervisor_email_reference,
                    user_personnummer=request_row.user_personnummer,
                    created_at=func.now(),
                )
            )

    return (
        True,
        {
            "id": str(request_row.id),
            "orgnr_normalized": request_row.orgnr_normalized,
            "user_personnummer": request_row.user_personnummer,
            "user_name": request_row.user_name,
            "user_email": request_row.user_email,
        },
        "approved",
    )


def reject_organization_link_request(
    request_id: int,
    supervisor_email_hash: str,
    orgnr: str,
    *,
    require_current_membership: bool = False,
) -> tuple[bool, dict[str, str] | None, str]:
    # Avslå en org-förfrågan.
    try:
        supervisor_email_reference = normalize_email_reference(supervisor_email_hash)
    except ValueError:
        return False, None, "invalid_supervisor"

    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().begin() as conn:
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

        lock_private_account_writes(conn, request_row.user_personnummer)
        if require_current_membership and not _supervisor_can_handle_organization(
            conn, supervisor_email_reference, normalized_orgnr
        ):
            return False, None, "invalid_supervisor"
        decision = conn.execute(
            update(organization_link_requests_table)
            .where(
                organization_link_requests_table.c.id == request_row.id,
                organization_link_requests_table.c.status == "pending",
            )
            .values(
                status="rejected",
                handled_by_supervisor_email=supervisor_email_reference,
                handled_at=func.now(),
            )
        )
        if not decision.rowcount:
            return False, None, "handled_request"

    return (
        True,
        {
            "id": str(request_row.id),
            "orgnr_normalized": request_row.orgnr_normalized,
            "user_personnummer": request_row.user_personnummer,
            "user_name": request_row.user_name,
            "user_email": request_row.user_email,
        },
        "rejected",
    )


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
    user_email: str | None,
    conn: Connection | None = None,
) -> int:
    # Uppdatera namn och e-post i öppna org-förfrågningar för användaren.
    if not _is_valid_hash(personnummer_hash):
        return 0
    fields = {"user_name": user_name}
    if user_email is not None:
        fields["user_email"] = normalize_email(user_email)
    statement = (
        update(organization_link_requests_table)
        .where(
            organization_link_requests_table.c.user_personnummer == personnummer_hash,
            organization_link_requests_table.c.status == "pending",
        )
        .values(**fields)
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
