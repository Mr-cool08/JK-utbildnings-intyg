# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Connection, case, func, insert, or_, select, update
from sqlalchemy.engine import RowMapping
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.companies import ensure_company as _ensure_company
from functions.companies import ensure_company_account, lock_company_writes
from functions.database import (
    admin_mail_attempts_table,
    application_requests_table,
    companies_table,
    company_users_table,
    pending_users_table,
    supervisor_connections_table,
    users_table,
    pending_supervisors_table,
    supervisors_table,
    get_engine,
)
from functions.hashing import (
    _is_valid_hash,
    email_lookup_values,
    hash_value,
    normalize_email,
    normalize_personnummer,
    validate_orgnr,
)
from functions.logging import configure_module_logger, mask_hash
from functions.private_account_lock import lock_private_account_writes
from functions.private_accounts import (
    PrivateAccountConflict,
    find_or_register_private_account,
    find_private_account,
    normalize_private_email,
    normalize_private_personnummer,
)
from functions.requests import as_bool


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

    with get_engine().begin() as conn:
        if normalized_type == "standard":
            lock_private_account_writes(conn, personnummer_hash or "", emails=(normalized_email,))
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
            lock_company_writes(conn, validated_orgnr)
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
    if not 1 <= application_id <= 2_147_483_647:
        return None
    with get_engine().connect() as conn:
        row = conn.execute(
            select(application_requests_table).where(
                application_requests_table.c.id == application_id
            )
        ).first()
    return dict(row._mapping) if row else None


def search_application_requests(
    *,
    status: str = "",
    account_type: str = "",
    search: str = "",
    from_time: datetime | None = None,
    through_time: datetime | None = None,
    sort: str = "newest",
    page: int = 1,
    per_page: int = 25,
) -> tuple[list[dict[str, Any]], bool]:
    if status not in ("", "pending", "approved", "rejected"):
        raise ValueError("Ange en giltig ansökningsstatus.")
    if account_type not in ("", "standard", "foretagskonto"):
        raise ValueError("Ange en giltig kontotyp.")
    if sort not in ("newest", "oldest", "name"):
        raise ValueError("Ange en giltig sortering.")
    if not 1 <= page <= 2_147_483_647 or not 1 <= per_page <= 100:
        raise ValueError("Ange en giltig sida och antal poster.")
    if len(search) > 200 or "\0" in search:
        raise ValueError("Sökningen får innehålla högst 200 tecken.")
    if from_time is not None and through_time is not None and from_time > through_time:
        raise ValueError("Från-datum får inte ligga efter till-datum.")

    table = application_requests_table
    query = select(*(column for column in table.c if column.name != "personnummer_hash"))
    if status:
        query = query.where(table.c.status == status)
    if account_type:
        query = query.where(table.c.account_type == account_type)
    if from_time is not None:
        query = query.where(table.c.created_at >= from_time)
    if through_time is not None:
        query = query.where(table.c.created_at <= through_time)
    search = search.strip()
    if search:
        if search.isascii() and search.isdecimal() and 1 <= (row_id := int(search)) <= 2_147_483_647:
            query = query.where(or_(table.c.id == row_id, table.c.orgnr_normalized == search))
        else:
            query = query.where(or_(*(
                column.icontains(search, autoescape=True)
                for column in (table.c.name, table.c.email, table.c.company_name, table.c.orgnr_normalized)
            )))
    order = {
        "newest": table.c.created_at.desc(),
        "oldest": table.c.created_at.asc(),
        "name": func.lower(table.c.name).asc(),
    }
    query = query.order_by(case((table.c.status == "pending", 0), else_=1), order[sort], table.c.id.desc())
    query = query.limit(per_page + 1).offset((page - 1) * per_page)
    with get_engine().connect() as conn:
        rows = conn.execute(query).mappings().all()
    return [dict(row) for row in rows[:per_page]], len(rows) > per_page


class ApplicationNotFound(ValueError):
    pass


class ApplicationConflict(ValueError):
    pass


def application_revision(application: dict[str, Any] | RowMapping) -> str:
    updated_at = application["updated_at"]
    return f"{application['id']}:{updated_at.isoformat() if updated_at else ''}"


def application_has_valid_identity(application: dict[str, Any] | RowMapping) -> bool:
    value = application.get("personnummer_hash")
    return isinstance(value, str) and _is_valid_hash(value.strip())


def _pending_application_for_update(conn: Connection, application_id: int) -> RowMapping:
    if not 1 <= application_id <= 2_147_483_647:
        raise ApplicationNotFound("Ansökan hittades inte.")
    table = application_requests_table
    # Matcha väntande status i själva skrivningen. Den håller radlåset till commit
    # även om en samtidig handläggare började med samma ansökan.
    result = conn.execute(
        update(table)
        .where(table.c.id == application_id, table.c.status == "pending")
        .values(updated_at=table.c.updated_at)
    )
    row = conn.execute(select(table).where(table.c.id == application_id)).mappings().one_or_none()
    if row is None:
        raise ApplicationNotFound("Ansökan hittades inte.")
    if result.rowcount != 1:
        raise ApplicationConflict("Ansökan är redan hanterad.")
    return row


def _check_application_revision(application: RowMapping, revision: str | None) -> None:
    if revision is not None and revision != application_revision(application):
        raise ApplicationConflict("Ansökan har ändrats. Ladda om uppgifterna och granska den igen.")


def _approve_standard_account(
    conn: Connection, personnummer_hash: str, email: str, name: str
) -> None:
    try:
        private_account = find_or_register_private_account(conn, personnummer_hash, email, name)
    except PrivateAccountConflict as exc:
        raise ValueError(
            "E-postadressen används redan för ett annat standardkonto eller personnumret "
            "är kopplat till en annan e-postadress."
        ) from exc
    if private_account.status != "created":
        raise ValueError("Det finns redan ett standardkonto med detta personnummer.")


def _provision_approved_application(conn: Connection, application: RowMapping) -> dict[str, Any]:
    account_type = application["account_type"]
    normalized_email = normalize_private_email(application["email"])
    personnummer_hash = (application["personnummer_hash"] or "").strip()
    if account_type == "standard":
        if not application_has_valid_identity(application):
            raise ValueError("Ansökan saknar personnummer och kan inte godkännas.")
        _approve_standard_account(conn, personnummer_hash, normalized_email, application["name"])
    elif account_type != "foretagskonto":
        raise ValueError("Ogiltig kontotyp.")

    stored_orgnr = (application["orgnr_normalized"] or "").strip()
    company_id: int | None = None
    company_created = False
    company_name = (application["company_name"] or "").strip()
    if stored_orgnr:
        stored_orgnr = validate_orgnr(stored_orgnr)
        company_id, company_created, company_name = _ensure_company(
            conn, stored_orgnr, company_name, application["invoice_address"],
            application["invoice_contact"], application["invoice_reference"],
        )

    supervisor = None
    if account_type == "foretagskonto":
        if company_id is None:
            raise ValueError("Organisationsnummer saknas för företagskontot.")
        existing = conn.scalar(
            select(company_users_table.c.id).where(
                company_users_table.c.company_id == company_id,
                company_users_table.c.role == "foretagskonto",
            )
        )
        if existing is not None:
            raise ValueError("Det finns redan ett företagskonto för detta organisationsnummer.")
        supervisor = ensure_company_account(
            conn,
            company_id=company_id,
            email=normalized_email,
            name=application["name"],
            application_id=application["id"],
            reuse_existing=True,
        )
        user_id = supervisor.account_id
    else:
        existing = conn.scalar(
            select(company_users_table.c.id).where(
                company_users_table.c.email.in_(email_lookup_values(normalized_email)),
                company_users_table.c.role == "standard",
            )
        )
        if existing is not None:
            raise ValueError("E-postadressen är redan registrerad.")
        inserted = conn.execute(
            insert(company_users_table).values(
                company_id=company_id,
                role="standard",
                name=application["name"],
                email=normalized_email,
                created_via_application_id=application["id"],
                created_at=func.now(),
                updated_at=func.now(),
            )
        )
        user_id = int(inserted.inserted_primary_key[0])

    return {
        "company_id": company_id,
        "user_id": user_id,
        "orgnr": stored_orgnr,
        "email": normalized_email,
        "supervisor_email": normalized_email if supervisor else None,
        "account_type": account_type,
        "name": application["name"],
        "company_name": company_name,
        "company_created": company_created,
        "invoice_address": application["invoice_address"],
        "invoice_contact": application["invoice_contact"],
        "invoice_reference": application["invoice_reference"],
        "user_activation_required": account_type == "standard",
        "user_personnummer_hash": personnummer_hash if account_type == "standard" else None,
        "pending_supervisor_created": supervisor.pending_created if supervisor else False,
        "supervisor_activation_required": supervisor.activation_required if supervisor else False,
        "supervisor_email_hash": supervisor.email_reference if supervisor else None,
    }


def _rejected_application_details(
    conn: Connection, application: RowMapping, reason: str | None
) -> dict[str, Any]:
    orgnr = (application["orgnr_normalized"] or "").strip()
    company = (application["company_name"] or "").strip()
    if not company and orgnr:
        company = conn.scalar(
            select(companies_table.c.name).where(companies_table.c.orgnr == orgnr)
        ) or f"organisationsnummer {orgnr}"
    if not company:
        company = "företagskontot" if application["account_type"] == "foretagskonto" else "standardkontot"
    return {
        "id": application["id"],
        "account_type": application["account_type"],
        "email": normalize_email(application["email"]),
        "orgnr": orgnr,
        "company_name": company,
        "name": application["name"],
        "decision_reason": reason,
    }


def _decide_application_request(
    application_id: int,
    reviewer: str,
    decision: str,
    reason: str | None,
    revision: str | None,
) -> dict[str, Any]:
    if reason is not None and (not isinstance(reason, str) or len(reason) > 1000 or "\0" in reason):
        raise ValueError("Motiveringen får innehålla högst 1000 tecken.")
    decision_reason = (reason or "").strip() or None
    if decision == "rejected" and decision_reason is None:
        decision_reason = "Ingen motivering angiven."
    admin = (reviewer or "").strip() or "okänd"

    try:
        with get_engine().begin() as conn:
            application = _pending_application_for_update(conn, application_id)
            _check_application_revision(application, revision)
            if decision == "approved":
                result = _provision_approved_application(conn, application)
                if decision_reason is not None:
                    result["decision_reason"] = decision_reason
                audit_action = "godkände ansökan"
            else:
                result = _rejected_application_details(conn, application, decision_reason)
                audit_action = "avslog ansökan"

            conn.execute(
                update(application_requests_table)
                .where(application_requests_table.c.id == application_id)
                .values(
                    status=decision,
                    reviewed_by=admin,
                    reviewed_at=func.now(),
                    decision_reason=decision_reason,
                    updated_at=datetime.now(timezone.utc),
                )
            )
            log_admin_action(admin, audit_action, f"application_id={application_id}", conn=conn)
    except IntegrityError as exc:
        raise ValueError("Kontot kunde inte registreras. Kontrollera om uppgifterna redan används.") from exc
    return result


def approve_application_request(
    application_id: int, reviewer: str, reason: str | None = None, *, revision: str | None = None
) -> dict[str, Any]:
    return _decide_application_request(application_id, reviewer, "approved", reason, revision)


def reject_application_request(
    application_id: int, reviewer: str, reason: str | None = None, *, revision: str | None = None
) -> dict[str, Any]:
    return _decide_application_request(application_id, reviewer, "rejected", reason, revision)


_APPLICATION_FIELDS = {
    "name": 255,
    "email": 254,
    "personnummer": 16,
    "orgnr_normalized": 16,
    "company_name": 255,
    "invoice_address": 1000,
    "invoice_contact": 255,
    "invoice_reference": 255,
    "comment": 2000,
}


def _validate_application_correction(
    conn: Connection, application: RowMapping, incoming: dict[str, str]
) -> dict[str, Any]:
    values: dict[str, Any] = dict(incoming)
    if "name" in values and not values["name"]:
        raise ValueError("Ange den sökandes namn.")
    if "email" in values:
        values["email"] = normalize_private_email(values["email"])
    email = values.get("email", application["email"])
    personnummer = values.pop("personnummer", "")
    is_standard = application["account_type"] == "standard"
    if is_standard:
        if set(values).intersection({
            "orgnr_normalized", "company_name", "invoice_address", "invoice_contact", "invoice_reference"
        }):
            raise ValueError("Använd företagsuppgifter för en företagsansökan.")
        if personnummer:
            values["personnummer_hash"] = hash_value(normalize_private_personnummer(personnummer))
        identity = values.get("personnummer_hash", application["personnummer_hash"])
        if identity:
            lock_private_account_writes(
                conn, identity, application["personnummer_hash"] or "", emails=(email, application["email"])
            )
            try:
                existing = find_private_account(conn, identity, email)
            except PrivateAccountConflict as exc:
                raise ValueError(
                    "Personnummer och e-post måste tillhöra samma standardkonto."
                ) from exc
            if existing is not None:
                raise ValueError("Det finns redan ett standardkonto för uppgifterna.")
        identity_conflict = application_requests_table.c.personnummer_hash == identity if identity else None
    else:
        if personnummer:
            raise ValueError("Personnummer används för standardansökningar.")
        if "orgnr_normalized" in values:
            values["orgnr_normalized"] = validate_orgnr(values["orgnr_normalized"])
        orgnr = values.get("orgnr_normalized", application["orgnr_normalized"])
        if orgnr:
            lock_company_writes(conn, orgnr, application["orgnr_normalized"])
        for field, message in (
            ("company_name", "Ange företagets namn."),
            ("invoice_address", "Ange en fakturaadress."),
            ("invoice_contact", "Ange en fakturakontakt."),
            ("invoice_reference", "Ange en fakturamärkning."),
        ):
            if field in values and not values[field]:
                raise ValueError(message)
        identity_conflict = application_requests_table.c.orgnr_normalized == orgnr if orgnr else None

    conflict = [application_requests_table.c.email.in_(email_lookup_values(email))]
    if identity_conflict is not None:
        conflict.append(identity_conflict)
    if conn.scalar(select(application_requests_table.c.id).where(
        application_requests_table.c.id != application["id"],
        application_requests_table.c.status == "pending",
        application_requests_table.c.account_type == application["account_type"],
        or_(*conflict),
    ).limit(1)) is not None:
        raise ValueError("Uppgifterna används redan i en annan väntande ansökan.")
    if "comment" in values:
        values["comment"] = values["comment"] or None
    return {name: value for name, value in values.items() if application[name] != value}


def update_pending_application(
    application_id: int, reviewer: str, values: object, *, revision: str
) -> bool:
    if not isinstance(values, dict) or set(values) - _APPLICATION_FIELDS.keys():
        raise ValueError("Ett eller flera av fälten kan inte ändras.")
    cleaned: dict[str, str] = {}
    for name, value in values.items():
        if not isinstance(value, str) or "\0" in value or len(value) > _APPLICATION_FIELDS[name]:
            raise ValueError("Kontrollera ansökans textfält och försök igen.")
        cleaned[name] = value.strip()
    with get_engine().begin() as conn:
        application = _pending_application_for_update(conn, application_id)
        _check_application_revision(application, revision)
        changes = _validate_application_correction(conn, application, cleaned)
        if not changes:
            return False
        conn.execute(
            update(application_requests_table)
            .where(application_requests_table.c.id == application_id)
            .values(**changes, updated_at=datetime.now(timezone.utc))
        )
        log_admin_action(
            reviewer, "kompletterade ansökan", f"application_id={application_id}", conn=conn
        )
    return True


def get_application_activation_request(application_id: int) -> dict[str, Any]:
    application = get_application_request(application_id)
    if application is None:
        raise ApplicationNotFound("Ansökan hittades inte.")
    if application["status"] != "approved":
        raise ApplicationConflict("Aktiveringsmejl kan skickas när ansökan är godkänd.")
    with get_engine().connect() as conn:
        if application["account_type"] == "standard":
            if not application_has_valid_identity(application):
                raise ApplicationConflict("Ansökan saknar en giltig personnummerreferens.")
            personnummer = application["personnummer_hash"].strip()
            pending_email = conn.scalar(
                select(pending_users_table.c.email).where(
                    pending_users_table.c.personnummer == personnummer,
                    pending_users_table.c.blocked.is_(False),
                )
            )
            if pending_email is None:
                raise ApplicationConflict("Standardkontot väntar inte på aktivering.")
            if pending_email in email_lookup_values(application["email"]):
                pending_email = application["email"]
            return {
                "email": normalize_private_email(pending_email),
                "account_type": "standard",
                "user_personnummer_hash": personnummer,
                "user_activation_required": True,
            }
        current_email = conn.scalar(
            select(company_users_table.c.email).where(
                company_users_table.c.created_via_application_id == application_id,
                company_users_table.c.role == "foretagskonto",
            )
        )
        if not current_email:
            raise ApplicationConflict("Företagskontot för ansökan hittades inte.")
        if current_email in email_lookup_values(application["email"]):
            current_email = application["email"]
        email = normalize_private_email(current_email)
        pending_exists = conn.scalar(
            select(pending_supervisors_table.c.id).where(
                pending_supervisors_table.c.email.in_(email_lookup_values(email)),
                pending_supervisors_table.c.blocked.is_(False),
            )
        )
        if pending_exists is None:
            raise ApplicationConflict("Företagskontot väntar inte på aktivering.")
        return {"email": email, "account_type": "foretagskonto", "supervisor_activation_required": True}


def get_latest_application_mail_attempt(application_id: int) -> dict[str, Any] | None:
    table = admin_mail_attempts_table
    query = select(table.c.state, table.c.error_code, table.c.created_at, table.c.finished_at).where(
        table.c.target == f"ansokan:{application_id}"
    ).order_by(table.c.id.desc()).limit(1)
    with get_engine().connect() as conn:
        row = conn.execute(query).mappings().one_or_none()
    return dict(row) if row is not None else None


def list_companies_for_invoicing(
    *, search: str = "", missing_only: bool = False, sort: str = "name",
    limit: int | None = None, offset: int = 0,
) -> List[Dict[str, Any]]:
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
        .order_by(
            companies_table.c.orgnr if sort == "orgnr" else func.lower(companies_table.c.name),
            companies_table.c.id,
        )
    )
    if search:
        query = query.where(
            func.lower(companies_table.c.name).contains(search.lower(), autoescape=True)
            | companies_table.c.orgnr.contains(search.replace("-", ""), autoescape=True)
        )
    if missing_only:
        query = query.where(
            (func.trim(func.coalesce(companies_table.c.invoice_address, "")) == "")
            | (func.trim(func.coalesce(companies_table.c.invoice_contact, "")) == "")
            | (func.trim(func.coalesce(companies_table.c.invoice_reference, "")) == "")
        )
    if limit is not None:
        query = query.limit(limit).offset(offset)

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
