# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import logging
import os
from contextlib import nullcontext
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import Connection, case, func, insert, select, update
from sqlalchemy.engine import Row
from sqlalchemy.exc import IntegrityError, OperationalError

from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    pending_users_table,
    supervisor_connections_table,
    users_table,
    pending_supervisors_table,
    get_engine,
)
from functions.hashing import (
    email_lookup_values,
    hash_value,
    normalize_email,
    normalize_personnummer,
    validate_orgnr,
)
from functions.logging import configure_module_logger, mask_hash
from functions.private_account_lock import lock_private_account_writes
from functions.requests import as_bool
from functions.supervisors import (
    company_credential_rows,
    company_email_reference_matches,
    company_login_dependencies,
)


logger = configure_module_logger(__name__)
DEV_MODE = as_bool(os.getenv("DEV_MODE"))
if DEV_MODE:
    logger.setLevel(logging.DEBUG)


def _clean_optional_text(value: Optional[str], max_length: int = 2000) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def _ensure_company(
    conn: Connection,
    orgnr: str,
    company_name: Optional[str],
    invoice_address: Optional[str] = None,
    invoice_contact: Optional[str] = None,
    invoice_reference: Optional[str] = None,
    *,
    preserve_existing: bool = False,
) -> Tuple[int, bool, str]:
    cleaned_name = (company_name or "").strip()
    cleaned_invoice_address = (invoice_address or "").strip()
    cleaned_invoice_contact = (invoice_contact or "").strip()
    cleaned_invoice_reference = (invoice_reference or "").strip()

    existing = conn.execute(
        select(companies_table)
        .where(companies_table.c.orgnr == orgnr)
        .with_for_update()
    ).first()
    if existing:
        if preserve_existing:
            return int(existing.id), False, existing.name
        updates: Dict[str, Any] = {}
        existing_name = existing.name
        if cleaned_name and existing_name != cleaned_name:
            updates["name"] = cleaned_name
        if cleaned_invoice_address and (existing.invoice_address or "") != cleaned_invoice_address:
            updates["invoice_address"] = cleaned_invoice_address
        if cleaned_invoice_contact and (existing.invoice_contact or "") != cleaned_invoice_contact:
            updates["invoice_contact"] = cleaned_invoice_contact
        if (
            cleaned_invoice_reference
            and (existing.invoice_reference or "") != cleaned_invoice_reference
        ):
            updates["invoice_reference"] = cleaned_invoice_reference
        if updates:
            updates["updated_at"] = func.now()
            conn.execute(
                update(companies_table).where(companies_table.c.id == existing.id).values(**updates)
            )
            if "name" in updates:
                existing_name = updates["name"]
        return int(existing.id), False, existing_name

    if not cleaned_name:
        raise ValueError("Företagsnamn saknas för detta organisationsnummer.")

    result = conn.execute(
        insert(companies_table).values(
            orgnr=orgnr,
            name=cleaned_name,
            invoice_address=cleaned_invoice_address or None,
            invoice_contact=cleaned_invoice_contact or None,
            invoice_reference=cleaned_invoice_reference or None,
            created_at=func.now(),
            updated_at=func.now(),
        )
    )
    if (
        result is None
        or not hasattr(result, "inserted_primary_key")
        or not result.inserted_primary_key
    ):
        raise ValueError("Misslyckades att skapa företag i databasen.")
    company_id = result.inserted_primary_key[0]
    return int(company_id), True, cleaned_name


def create_application_request(
    account_type: str,
    name: str,
    email: str,
    orgnr: str,
    company_name: Optional[str],
    comment: Optional[str],
    invoice_address: Optional[str] = None,
    invoice_contact: Optional[str] = None,
    invoice_reference: Optional[str] = None,
    personnummer: Optional[str] = None,
    *,
    connection: Connection | None = None,
) -> int:
    allowed_types = {"standard", "foretagskonto"}
    normalized_type = (account_type or "").strip().lower()
    if normalized_type not in allowed_types:
        raise ValueError("Ogiltig kontotyp.")

    cleaned_name = (name or "").strip()
    if not cleaned_name:
        raise ValueError("Namn saknas. Ange ditt fullständiga namn så att vi kan behandla ansökan.")

    normalized_email = normalize_email(email)
    personnummer_hash: Optional[str] = None
    if normalized_type == "standard":
        cleaned_personnummer = (personnummer or "").strip()
        if not cleaned_personnummer:
            raise ValueError(
                "Personnummer krävs för standardkonton. Ange personnumret i formatet ÅÅMMDDXXXX."
            )
        try:
            normalized_personnummer = normalize_personnummer(cleaned_personnummer)
        except ValueError as exc:
            raise ValueError(
                "Ogiltigt personnummer. Kontrollera att du skrivit ÅÅMMDDXXXX."
            ) from exc
        personnummer_hash = hash_value(normalized_personnummer)
    raw_orgnr = (orgnr or "").strip()
    if normalized_type == "standard":
        if raw_orgnr:
            raise ValueError("Standardkonton kan inte kopplas till organisationsnummer i ansökan.")
        validated_orgnr = ""
    else:
        validated_orgnr = validate_orgnr(raw_orgnr)
    cleaned_company = (company_name or "").strip()
    if normalized_type == "foretagskonto" and not cleaned_company:
        raise ValueError(
            "Företagsnamn krävs för företagskonton. Ange namnet precis som det ska visas i portalen och på fakturan."
        )

    cleaned_comment = _clean_optional_text(comment)
    cleaned_invoice_address = _clean_optional_text(invoice_address, max_length=1000)
    cleaned_invoice_contact = _clean_optional_text(invoice_contact, max_length=255)
    cleaned_invoice_reference = _clean_optional_text(invoice_reference, max_length=255)

    if normalized_type == "foretagskonto":
        if not cleaned_invoice_address:
            raise ValueError(
                "Fakturaadress krävs för företagskonton. Lägg till gatuadress, postnummer och ort så att vi kan fakturera rätt."
            )
        if not cleaned_invoice_contact:
            raise ValueError(
                "Kontaktperson för fakturering krävs för företagskonton. Skriv vem vi kan kontakta om fakturan."
            )
        if not cleaned_invoice_reference:
            raise ValueError(
                "Märkning för fakturering krävs för företagskonton. Lägg till eventuell referens eller beställningskod."
            )
    else:
        cleaned_invoice_address = None
        cleaned_invoice_contact = None
        cleaned_invoice_reference = None

    stored_company = cleaned_company if cleaned_company else ""

    with (nullcontext(connection) if connection is not None else get_engine().begin()) as conn:
        if normalized_type == "standard":
            existing_user = conn.execute(
                select(users_table.c.id).where(users_table.c.personnummer == personnummer_hash)
            ).first()
            pending_user = conn.execute(
                select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == personnummer_hash
                )
            ).first()
            pending_application = conn.execute(
                select(application_requests_table.c.id).where(
                    application_requests_table.c.personnummer_hash == personnummer_hash,
                    application_requests_table.c.account_type == "standard",
                    application_requests_table.c.status == "pending",
                )
            ).first()
            if existing_user or pending_user or pending_application:
                raise ValueError("Det finns redan ett standardkonto med detta personnummer.")
        if normalized_type == "foretagskonto" and validated_orgnr:
            existing_company_user = conn.execute(
                select(company_users_table.c.id)
                .select_from(
                    company_users_table.join(
                        companies_table,
                        company_users_table.c.company_id == companies_table.c.id,
                    )
                )
                .where(
                    companies_table.c.orgnr == validated_orgnr,
                    company_users_table.c.role == "foretagskonto",
                )
            ).first()
            pending_application = conn.execute(
                select(application_requests_table.c.id).where(
                    application_requests_table.c.orgnr_normalized == validated_orgnr,
                    application_requests_table.c.account_type == "foretagskonto",
                    application_requests_table.c.status == "pending",
                )
            ).first()
            if existing_company_user or pending_application:
                raise ValueError("Det finns redan ett företagskonto för detta organisationsnummer.")
        # Prevent duplicate pending applications for the same email + orgnr combination.
        pending_query = select(application_requests_table).where(
            application_requests_table.c.email == normalized_email,
            application_requests_table.c.status == "pending",
            application_requests_table.c.account_type == normalized_type,
        )
        if validated_orgnr:
            pending_query = pending_query.where(
                application_requests_table.c.orgnr_normalized == validated_orgnr
            )
        else:
            pending_query = pending_query.where(application_requests_table.c.orgnr_normalized == "")
        existing_pending = conn.execute(pending_query).first()
        if existing_pending:
            raise ValueError(
                "Du har redan skickat samma typ av ansökan. Vänta på beslut eller kontakta support om du behöver ändra uppgifterna."
            )
        result = conn.execute(
            insert(application_requests_table).values(
                account_type=normalized_type,
                name=cleaned_name,
                email=normalized_email,
                orgnr_normalized=validated_orgnr,
                company_name=stored_company,
                comment=cleaned_comment,
                invoice_address=cleaned_invoice_address,
                invoice_contact=cleaned_invoice_contact,
                invoice_reference=cleaned_invoice_reference,
                personnummer_hash=personnummer_hash,
                status="pending",
                created_at=func.now(),
                updated_at=func.now(),
            )
        )
        if (
            result is None
            or not hasattr(result, "inserted_primary_key")
            or not result.inserted_primary_key
        ):
            raise ValueError("Misslyckades att skapa ansökan i databasen.")
        request_id = result.inserted_primary_key[0]

    email_hash = hash_value(normalized_email)
    logger.info(
        "Mottog kontoansökan %s för %s",
        request_id,
        mask_hash(email_hash),
    )
    return int(request_id)


def list_application_requests(status: Optional[str] = None) -> List[Dict[str, Any]]:
    allowed_statuses = {"pending", "approved", "rejected"}
    query = select(application_requests_table).order_by(
        application_requests_table.c.created_at.desc()
    )
    if status:
        normalized = status.strip().lower()
        if normalized not in allowed_statuses:
            raise ValueError("Ogiltig status.")
        query = query.where(application_requests_table.c.status == normalized)

    with get_engine().connect() as conn:
        rows = conn.execute(query)
        return [dict(row._mapping) for row in rows]


def get_application_request(application_id: int) -> Optional[Dict[str, Any]]:
    with get_engine().connect() as conn:
        row = conn.execute(
            select(application_requests_table).where(
                application_requests_table.c.id == application_id
            )
        ).first()
    return dict(row._mapping) if row else None


class ApplicationNotFound(ValueError):
    pass


class ApplicationAlreadyDecided(ValueError):
    pass


def _lock_pending_application(conn: Connection, application_id: int) -> Any:
    if conn.dialect.name == "postgresql":
        # Privata kontoändringar tar personlåset före ändringar av ansökan.
        person_reference = conn.scalar(
            select(application_requests_table.c.personnummer_hash).where(
                application_requests_table.c.id == application_id,
                application_requests_table.c.account_type == "standard",
                application_requests_table.c.status == "pending",
            )
        )
        if person_reference:
            lock_private_account_writes(conn, person_reference)

    # Lås en fortfarande väntande rad före kontoskapande, även i SQLite.
    claimed_id = conn.execute(
        update(application_requests_table)
        .where(
            application_requests_table.c.id == application_id,
            application_requests_table.c.status == "pending",
        )
        .values(updated_at=application_requests_table.c.updated_at)
        .returning(application_requests_table.c.id)
    ).scalar_one_or_none()
    application = conn.execute(
        select(application_requests_table).where(
            application_requests_table.c.id == application_id
        )
    ).first()
    if application is None:
        raise ApplicationNotFound("Ansökan hittades inte.")
    if claimed_id is None:
        raise ApplicationAlreadyDecided("Ansökan är redan hanterad.")
    return application


def _lock_company_application_credentials(
    conn: Connection, references: tuple[str, str],
) -> tuple[Row[Any] | None, Row[Any] | None]:
    try:
        # Fristående kontoändringar tar samma radlås. Vänta inte på en ändring
        # eftersom äldre e-posträttning kan behöva låset på själva ansökan.
        accounts = company_credential_rows(
            conn, references, lock=True, nowait=True, include_legacy_spellings=True
        )
        if conn.dialect.name == "postgresql":
            # En väntande inloggning kan ha blivit aktiv mellan de två läsningarna.
            accounts = company_credential_rows(
                conn, references, lock=True, nowait=True, include_legacy_spellings=True
            )
    except OperationalError as error:
        sqlstate = getattr(error.orig, "sqlstate", getattr(error.orig, "pgcode", None))
        if sqlstate != "55P03":
            raise
        raise ValueError("Företagsinloggningen ändras samtidigt. Försök igen.") from None

    credentials = [*accounts["active"], *accounts["pending"]]
    if len(credentials) > 1 or any(account.email not in references for account in credentials):
        raise ValueError("Företagsinloggningens e-postreferenser behöver utredas före godkännandet.")

    active = accounts["active"]
    pending = accounts["pending"]
    return active[0] if active else None, pending[0] if pending else None


def approve_application_request(
    application_id: int,
    reviewer: str,
    *,
    conn: Connection | None = None,
    reason: str | None = None,
    strict: bool = False,
) -> Dict[str, Any]:
    # Approve an application request and create the corresponding company and company user.
    normalized_reviewer = (reviewer or "").strip() or "okänd"

    pending_supervisor_created = False
    supervisor_activation_required = False
    supervisor_email_hash: Optional[str] = None
    user_activation_required = False
    user_personnummer_hash: Optional[str] = None

    supplied_connection = conn is not None
    transaction = nullcontext(conn) if conn is not None else get_engine().begin()
    with transaction as conn:
        application = _lock_pending_application(conn, application_id)
        if strict and not (application.name or "").strip():
            raise ValueError("Kontaktpersonens namn saknas.")
        if application.account_type == "standard":
            if not (application.personnummer_hash or "").strip():
                raise ValueError("Ansökan saknar personnummer och kan inte godkännas.")
            lock_private_account_writes(
                conn, (application.personnummer_hash or "").strip(), emails=(application.email,)
            )
        elif strict:
            if application.account_type != "foretagskonto":
                raise ValueError("Ansökans kontotyp saknar stöd.")
            validate_orgnr(application.orgnr_normalized)
            required_values = (
                application.name,
                application.company_name,
                application.invoice_address,
                application.invoice_contact,
                application.invoice_reference,
            )
            if any(not (value or "").strip() for value in required_values):
                raise ValueError(
                    "Ansökan saknar obligatoriska kontakt- eller fakturauppgifter."
                )

        stored_orgnr = (application.orgnr_normalized or "").strip()
        company_id: Optional[int]
        created: bool = False
        if stored_orgnr:
            validated_orgnr = validate_orgnr(stored_orgnr)
            company_id, created, company_display = _ensure_company(
                conn,
                validated_orgnr,
                application.company_name,
                application.invoice_address,
                application.invoice_contact,
                application.invoice_reference,
                preserve_existing=strict,
            )
        else:
            validated_orgnr = ""
            company_id = None
            company_display = (application.company_name or "").strip()

        if application.account_type == "foretagskonto" and company_id is not None:
            existing_foretagskonto = conn.execute(
                select(company_users_table.c.id).where(
                    company_users_table.c.company_id == company_id,
                    company_users_table.c.role == "foretagskonto",
                )
            ).first()
            if existing_foretagskonto:
                raise ValueError("Det finns redan ett företagskonto för detta organisationsnummer.")

        normalized_email = normalize_email(application.email)
        email_references = email_lookup_values(normalized_email)
        membership_email = company_users_table.c.email
        email_matches = membership_email.in_(email_references)
        active_credential = pending_credential = None
        if application.account_type == "foretagskonto":
            active_credential, pending_credential = _lock_company_application_credentials(
                conn, email_references,
            )
            email_matches = company_email_reference_matches(
                conn, membership_email, email_references, include_legacy_spellings=True
            )

        # Lås kontot först och kontrollera sedan om någon redan äger inloggningen.
        existing_user = conn.execute(
            select(company_users_table.c.id).where(
                email_matches,
                company_users_table.c.role == application.account_type,
            )
        ).first()
        if existing_user:
            raise ValueError("E-postadressen är redan registrerad.")

        # Äldre kopplingar kan finnas kvar även när inloggningen har tagits bort.
        if application.account_type == "foretagskonto":
            dependencies = company_login_dependencies(
                conn, email_references, active_account=active_credential,
                include_legacy_spellings=True,
            )
            if dependencies.blocks_attachment:
                raise ValueError(
                    "Granska inloggningens äldre kopplingar, förfrågningar och "
                    "återställningar före godkännandet."
                )

        try:
            result = conn.execute(
                insert(company_users_table).values(
                    company_id=company_id,
                    role=application.account_type,
                    name=application.name,
                    email=normalized_email,
                    created_via_application_id=application.id,
                    created_at=func.now(),
                    updated_at=func.now(),
                )
            )
        except IntegrityError as exc:
            raise ValueError("E-postadressen är redan registrerad.") from exc
        if (
            result is None
            or not hasattr(result, "inserted_primary_key")
            or not result.inserted_primary_key
        ):
            raise ValueError("Misslyckades att skapa företagskonto i databasen.")
        user_id = result.inserted_primary_key[0]

        if application.account_type == "standard":
            stored_personnummer_hash = (application.personnummer_hash or "").strip()
            user_personnummer_hash = stored_personnummer_hash
            email_values = email_lookup_values(normalized_email)
            existing_user = conn.execute(
                select(users_table.c.id).where(
                    users_table.c.personnummer == stored_personnummer_hash
                )
            ).first()
            pending_user = conn.execute(
                select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == stored_personnummer_hash
                )
            ).first()
            if existing_user or pending_user:
                raise ValueError("Det finns redan ett standardkonto med detta personnummer.")
            existing_email_user = conn.execute(
                select(users_table.c.id, users_table.c.personnummer).where(
                    users_table.c.email.in_(email_values)
                )
            ).first()
            pending_email = conn.execute(
                select(
                    pending_users_table.c.id,
                    pending_users_table.c.personnummer,
                ).where(
                    pending_users_table.c.email.in_(email_values),
                )
            ).first()
            if (
                existing_email_user
                and existing_email_user.personnummer != stored_personnummer_hash
            ) or (
                pending_email
                and pending_email.personnummer != stored_personnummer_hash
            ):
                raise ValueError("E-postadressen används redan för ett annat standardkonto.")

            if not existing_user and not existing_email_user:
                if pending_user or pending_email:
                    user_activation_required = True
                else:
                    try:
                        conn.execute(
                            insert(pending_users_table).values(
                                username=application.name,
                                email=normalized_email,
                                personnummer=stored_personnummer_hash,
                                orgnr_normalized="",
                            )
                        )
                    except IntegrityError:
                        logger.info(
                            "Pending standardkonto finns redan för %s",
                            mask_hash(stored_personnummer_hash),
                        )
                    user_activation_required = True

        if application.account_type == "foretagskonto":
            cleaned_name = (application.name or "").strip()

            if active_credential is not None:
                supervisor_email_hash = active_credential.email
                supervisor_activation_required = False
            elif pending_credential is not None:
                supervisor_email_hash = pending_credential.email
                supervisor_activation_required = True
                if cleaned_name and pending_credential.name != cleaned_name:
                    conn.execute(
                        update(pending_supervisors_table)
                        .where(pending_supervisors_table.c.id == pending_credential.id)
                        .values(name=cleaned_name)
                    )
            else:
                conn.execute(
                    insert(pending_supervisors_table).values(
                        email=normalized_email,
                        name=cleaned_name,
                        created_at=func.now(),
                    )
                )
                supervisor_email_hash = normalized_email
                pending_supervisor_created = True
                supervisor_activation_required = True

        conn.execute(
            update(application_requests_table)
            .where(application_requests_table.c.id == application.id)
            .values(
                status="approved",
                reviewed_by=normalized_reviewer,
                reviewed_at=func.now(),
                decision_reason=reason,
                updated_at=func.now(),
            )
        )

    if not supplied_connection:
        logger.info("Ansökan %s godkänd av %s", application_id, normalized_reviewer)
    return {
        "company_id": int(company_id) if company_id is not None else None,
        "user_id": int(user_id),
        "orgnr": validated_orgnr,
        "email": normalized_email,
        "supervisor_email": normalized_email
        if application.account_type == "foretagskonto"
        else None,
        "account_type": application.account_type,
        "name": application.name,
        "company_name": company_display,
        "company_created": created if company_id is not None else False,
        "invoice_address": application.invoice_address,
        "invoice_contact": application.invoice_contact,
        "invoice_reference": application.invoice_reference,
        "user_activation_required": user_activation_required,
        "user_personnummer_hash": user_personnummer_hash,
        "pending_supervisor_created": pending_supervisor_created,
        "supervisor_activation_required": supervisor_activation_required,
        "supervisor_email_hash": supervisor_email_hash,
    }


def reject_application_request(
    application_id: int,
    reviewer: str,
    reason: str | None = None,
    *,
    conn: Connection | None = None,
) -> Dict[str, Any]:
    normalized_reviewer = (reviewer or "").strip() or "okänd"
    normalized_reason = (reason or "").strip()
    decision_reason = normalized_reason or "Ingen motivering angiven."

    supplied_connection = conn is not None
    transaction = nullcontext(conn) if conn is not None else get_engine().begin()
    with transaction as conn:
        application = _lock_pending_application(conn, application_id)
        stored_orgnr = (application.orgnr_normalized or "").strip()
        try:
            validated_orgnr = validate_orgnr(stored_orgnr) if stored_orgnr else ""
        except ValueError:
            if not supplied_connection:
                raise
            validated_orgnr = ""

        company_display = (application.company_name or "").strip()
        if not company_display and validated_orgnr:
            existing_company = conn.execute(
                select(companies_table.c.name).where(companies_table.c.orgnr == validated_orgnr)
            ).first()
            if existing_company and existing_company.name:
                company_display = existing_company.name
            else:
                company_display = f"organisationsnummer {validated_orgnr}"
        if not company_display:
            company_display = "standardkontot"

        conn.execute(
            update(application_requests_table)
            .where(application_requests_table.c.id == application.id)
            .values(
                status="rejected",
                reviewed_by=normalized_reviewer,
                reviewed_at=func.now(),
                decision_reason=decision_reason,
                updated_at=func.now(),
            )
        )

    try:
        normalized_email = normalize_email(application.email)
    except ValueError:
        if not supplied_connection:
            raise
        normalized_email = ""
    if not supplied_connection:
        logger.info("Ansökan %s avslogs av %s", application_id, normalized_reviewer)
    return {
        "orgnr": validated_orgnr,
        "email": normalized_email,
        "account_type": application.account_type,
        "name": application.name,
        "company_name": company_display,
        "decision_reason": decision_reason,
    }


def list_companies_for_invoicing() -> List[Dict[str, Any]]:
    # Returnerar företag med företagskonton och deras fakturauppgifter.
    foretagskonto_count_expr = func.sum(
        case((company_users_table.c.role == "foretagskonto", 1), else_=0)
    ).label("foretagskonto_count")

    query = (
        select(
            companies_table.c.id,
            companies_table.c.name,
            companies_table.c.orgnr,
            companies_table.c.invoice_address,
            companies_table.c.invoice_contact,
            companies_table.c.invoice_reference,
            foretagskonto_count_expr,
        )
        .select_from(
            companies_table.join(
                company_users_table,
                company_users_table.c.company_id == companies_table.c.id,
            )
        )
        .group_by(
            companies_table.c.id,
            companies_table.c.name,
            companies_table.c.orgnr,
            companies_table.c.invoice_address,
            companies_table.c.invoice_contact,
            companies_table.c.invoice_reference,
        )
        .having(foretagskonto_count_expr > 0)
        .order_by(companies_table.c.name)
    )

    with get_engine().connect() as conn:
        rows = conn.execute(query).fetchall()

        company_ids = [int(row._mapping["id"]) for row in rows]
        connected_user_count_by_company: Dict[int, int] = {
            company_id: 0 for company_id in company_ids
        }

        if company_ids:
            supervisor_rows = conn.execute(
                select(company_users_table.c.company_id, company_users_table.c.email).where(
                    company_users_table.c.company_id.in_(company_ids),
                    company_users_table.c.role == "foretagskonto",
                )
            ).fetchall()

            company_ids_by_supervisor_hash: Dict[str, set[int]] = {}
            for row in supervisor_rows:
                if row.company_id is None:
                    continue
                try:
                    supervisor_references = email_lookup_values(row.email)
                except ValueError:
                    supervisor_references = (row.email,)
                for supervisor_reference in supervisor_references:
                    company_ids_by_supervisor_hash.setdefault(
                        supervisor_reference, set()
                    ).add(int(row.company_id))

            if company_ids_by_supervisor_hash:
                connection_rows = conn.execute(
                    select(
                        supervisor_connections_table.c.supervisor_email,
                        supervisor_connections_table.c.user_personnummer,
                    ).where(
                        supervisor_connections_table.c.supervisor_email.in_(
                            tuple(company_ids_by_supervisor_hash.keys())
                        )
                    )
                ).fetchall()

                connected_users_by_company: Dict[int, set[str]] = {
                    company_id: set() for company_id in company_ids
                }
                for row in connection_rows:
                    for company_id in company_ids_by_supervisor_hash.get(
                        row.supervisor_email, set()
                    ):
                        connected_users_by_company[company_id].add(row.user_personnummer)

                connected_user_count_by_company = {
                    company_id: len(user_hashes)
                    for company_id, user_hashes in connected_users_by_company.items()
                }

    companies: List[Dict[str, Any]] = []
    for row in rows:
        mapping = row._mapping
        company_id = int(mapping["id"])
        companies.append(
            {
                "id": company_id,
                "name": mapping["name"],
                "orgnr": mapping["orgnr"],
                "invoice_address": mapping.get("invoice_address"),
                "invoice_contact": mapping.get("invoice_contact"),
                "invoice_reference": mapping.get("invoice_reference"),
                "foretagskonto_count": int(mapping["foretagskonto_count"] or 0),
                "user_count": connected_user_count_by_company.get(company_id, 0),
            }
        )

    return companies
