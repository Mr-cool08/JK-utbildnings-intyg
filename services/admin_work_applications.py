from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy import Connection, Select, Table, and_, func, or_, select
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.applications import (
    approve_application_request,
    reject_application_request,
)
from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    get_engine,
    pending_supervisors_table,
    pending_users_table,
    supervisors_table,
    users_table,
)
from functions.hashing import email_lookup_values, normalize_email, validate_orgnr
from services.admin_certificate_queries import contains_swedish


_APPLICATION = application_requests_table.c
_STATUSES = ("pending", "approved", "rejected")
_ACCOUNT_TYPES = ("foretagskonto", "standard")
_LIST_COLUMNS = (
    _APPLICATION.id,
    _APPLICATION.account_type,
    _APPLICATION.name,
    _APPLICATION.email,
    _APPLICATION.orgnr_normalized,
    _APPLICATION.company_name,
    _APPLICATION.status,
    _APPLICATION.reviewed_by,
    _APPLICATION.reviewed_at,
    _APPLICATION.created_at,
)
_ORDERS = {
    "newest": (_APPLICATION.created_at.desc(), _APPLICATION.id.desc()),
    "oldest": (_APPLICATION.created_at.asc(), _APPLICATION.id.asc()),
    "name": (func.lower(_APPLICATION.name), _APPLICATION.id.asc()),
}
_APPROVAL_MAIL_KINDS = (
    "application_private_activation",
    "application_company_activation",
    "application_company_reset",
)

QueueMail = Callable[[Connection, str, int], int | str | None]


def _email_address(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return normalize_email(value)
    except ValueError:
        return None


def _application_view(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **row,
        "email": _email_address(row["email"]),
        "mail_status": (
            None if row["status"] == "pending" else row.get("mail_status") or "unknown"
        ),
        "mail_id": row.get("mail_id"),
    }


def _include_delivery(statement: Select, deliveries: Table | None) -> Select:
    if deliveries is None:
        return statement
    delivery = deliveries.alias("application_decision_delivery")
    latest_id = (
        select(delivery.c.id)
        .where(
            delivery.c.object_id == _APPLICATION.id,
            or_(
                and_(
                    _APPLICATION.status == "approved",
                    delivery.c.kind.in_(_APPROVAL_MAIL_KINDS),
                ),
                and_(
                    _APPLICATION.status == "rejected",
                    delivery.c.kind == "application_rejected",
                ),
            ),
        )
        .order_by(delivery.c.id.desc())
        .limit(1)
        .correlate(application_requests_table)
        .scalar_subquery()
    )
    return statement.add_columns(
        deliveries.c.id.label("mail_id"),
        deliveries.c.state.label("mail_status"),
    ).select_from(application_requests_table.outerjoin(deliveries, deliveries.c.id == latest_id))


def list_applications(
    *,
    query: str = "",
    status: str = "",
    account_type: str = "",
    sort: str = "newest",
    page: int = 1,
    per_page: int = 30,
    mail_deliveries: Table | None = None,
) -> tuple[list[dict[str, Any]], int]:
    filters = []
    if status in _STATUSES:
        filters.append(_APPLICATION.status == status)
    if account_type in _ACCOUNT_TYPES:
        filters.append(_APPLICATION.account_type == account_type)
    search = query.strip()[:160]
    if search:
        engine = get_engine()
        search_filters = [
            contains_swedish(engine, column, search)
            for column in (
                _APPLICATION.name,
                _APPLICATION.email,
                _APPLICATION.company_name,
                _APPLICATION.orgnr_normalized,
            )
        ]
        if search.isascii() and search.isdecimal() and len(search) <= 9:
            search_filters.append(_APPLICATION.id == int(search))
        orgnr = re.sub(r"[\s-]", "", search)
        if len(orgnr) == 10 and orgnr.isascii() and orgnr.isdecimal():
            search_filters.append(_APPLICATION.orgnr_normalized == orgnr)
        filters.append(or_(*search_filters))

    size = min(max(per_page, 1), 100)
    offset = (max(1, page) - 1) * size
    statement = (
        _include_delivery(select(*_LIST_COLUMNS), mail_deliveries)
        .where(*filters)
        .order_by(*_ORDERS.get(sort, _ORDERS["newest"]))
        .limit(size)
        .offset(offset)
    )
    with get_engine().connect() as conn:
        total = conn.execute(
            select(func.count()).select_from(application_requests_table).where(*filters)
        ).scalar_one()
        rows = conn.execute(statement).mappings()
        return [_application_view(row) for row in rows], total


def _account_link(conn: Connection, application: Mapping[str, Any]) -> dict[str, Any]:
    if application["account_type"] == "standard":
        person_reference = application["personnummer_hash"]
        if person_reference:
            for kind, table in (
                ("active", users_table),
                ("pending", pending_users_table),
            ):
                person = conn.execute(
                    select(table.c.id, table.c.email).where(
                        table.c.personnummer == person_reference
                    )
                ).one_or_none()
                if person:
                    return {
                        "person_kind": kind,
                        "person_id": person.id,
                        "activation_status": kind,
                        "account_email": _email_address(person.email),
                    }
    elif application["account_type"] == "foretagskonto":
        company_user = conn.execute(
            select(
                company_users_table.c.id,
                companies_table.c.id.label("company_id"),
                companies_table.c.name.label("company_display"),
                company_users_table.c.email,
            )
            .select_from(
                company_users_table.join(
                    companies_table,
                    company_users_table.c.company_id == companies_table.c.id,
                )
            )
            .where(
                company_users_table.c.created_via_application_id == application["id"],
                company_users_table.c.role == "foretagskonto",
            )
            .limit(2)
        ).all()
        if len(company_user) == 1:
            account = company_user[0]
            contact_address = _email_address(account.email)
            account_link = {
                "company_id": account.company_id,
                "company_user_id": account.id,
                "company_display": account.company_display,
                "activation_status": "missing",
                "account_email": contact_address,
            }
            if contact_address:
                references = email_lookup_values(contact_address)
            else:
                references = (account.email,)
            for kind, table in (
                ("active", supervisors_table),
                ("pending", pending_supervisors_table),
            ):
                identities = (
                    conn.execute(select(table.c.id).where(table.c.email.in_(references)).limit(2))
                    .scalars()
                    .all()
                )
                if len(identities) == 1:
                    account_link.update(activation_status=kind, supervisor_id=identities[0])
                    break
                if len(identities) > 1:
                    break
            return account_link
    return {"activation_status": "missing"}


def _pending_findings(
    conn: Connection, application: Mapping[str, Any]
) -> tuple[list[str], list[str]]:
    blockers: list[str] = []
    warnings: list[str] = []
    email = _email_address(application["email"])
    if not email:
        blockers.append("En giltig e-postadress saknas.")
    if not str(application["name"] or "").strip():
        blockers.append("Kontaktpersonens namn saknas.")

    if application["account_type"] == "foretagskonto":
        orgnr = None
        try:
            orgnr = validate_orgnr(application["orgnr_normalized"])
        except ValueError:
            blockers.append("Ett giltigt organisationsnummer saknas.")
        for field, label in (
            ("company_name", "Företagsnamn"),
            ("invoice_address", "Fakturaadress"),
            ("invoice_contact", "Fakturakontakt"),
            ("invoice_reference", "Fakturareferens"),
        ):
            if not str(application[field] or "").strip():
                blockers.append(f"{label} saknas.")

        if orgnr:
            company = conn.execute(
                select(companies_table.c.id).where(companies_table.c.orgnr == orgnr)
            ).scalar_one_or_none()
            if company is not None:
                company_account_exists = conn.execute(
                    select(company_users_table.c.id)
                    .where(
                        company_users_table.c.company_id == company,
                        company_users_table.c.role == "foretagskonto",
                    )
                    .limit(1)
                ).scalar_one_or_none()
                if company_account_exists is not None:
                    blockers.append("Ett företagskonto finns redan för organisationsnumret.")
                else:
                    warnings.append(
                        "Organisationen finns i registret. "
                        "Granska de sparade organisationsuppgifterna före beslut."
                    )
            other_application = conn.execute(
                select(_APPLICATION.id)
                .where(
                    _APPLICATION.orgnr_normalized == orgnr,
                    _APPLICATION.account_type == "foretagskonto",
                    _APPLICATION.status == "pending",
                    _APPLICATION.id != application["id"],
                )
                .limit(1)
            ).scalar_one_or_none()
            if other_application is not None:
                warnings.append("En annan väntande ansökan har samma organisationsnummer.")
        if email:
            other_account = conn.execute(
                select(company_users_table.c.id)
                .where(
                    company_users_table.c.email.in_(email_lookup_values(email)),
                    company_users_table.c.role == "foretagskonto",
                )
                .limit(1)
            ).scalar_one_or_none()
            if other_account is not None:
                blockers.append("E-postadressen används redan av ett företagskonto.")
    elif application["account_type"] == "standard":
        if not str(application["personnummer_hash"] or "").strip():
            blockers.append("Personnummer saknas i den äldre ansökan.")
        for table in (users_table, pending_users_table):
            references = [table.c.personnummer == application["personnummer_hash"]]
            if email:
                references.append(table.c.email.in_(email_lookup_values(email)))
            account = conn.execute(
                select(table.c.id).where(or_(*references)).limit(1)
            ).scalar_one_or_none()
            if account is not None:
                blockers.append("Ett privatkonto använder redan personnumret eller e-postadressen.")
                break
    else:
        blockers.append("Ansökans kontotyp saknar stöd.")
    return blockers, warnings


def get_application(
    application_id: int, *, mail_deliveries: Table | None = None
) -> dict[str, Any] | None:
    statement = _include_delivery(select(application_requests_table), mail_deliveries)
    with get_engine().connect() as conn:
        row = (
            conn.execute(statement.where(_APPLICATION.id == application_id))
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        if row["status"] == "pending":
            blockers, warnings = _pending_findings(conn, row)
            links: dict[str, Any] = {"activation_status": None}
        else:
            blockers, warnings = [], []
            links = (
                _account_link(conn, row)
                if row["status"] == "approved"
                else {"activation_status": None}
            )

    fields = {key: value for key, value in row.items() if key != "personnummer_hash"}
    return {
        **_application_view(fields),
        **links,
        "blockers": blockers,
        "warnings": warnings,
    }


def decide_application(
    application_id: int,
    decision: str,
    reason: str,
    *,
    actor_id: int,
    actor_name: str,
    queue_mail: QueueMail | None = None,
) -> dict[str, Any]:
    if decision not in ("approved", "rejected"):
        raise ValueError("Välj om ansökan ska godkännas eller avslås.")
    reason = reason.strip()
    if len(reason) > 2000:
        raise ValueError("Motiveringen får innehålla högst 2 000 tecken.")
    if decision == "rejected" and not reason:
        raise ValueError("Ange en motivering för avslaget.")

    try:
        with get_engine().begin() as conn:
            if decision == "approved":
                result = approve_application_request(
                    application_id,
                    actor_name,
                    conn=conn,
                    reason=reason or None,
                    strict=True,
                )
                action = "godkände ansökan"
                if result["supervisor_activation_required"]:
                    mail_kind = "company_activation"
                elif result["account_type"] == "foretagskonto":
                    mail_kind = "company_access"
                else:
                    mail_kind = "private_activation"
            else:
                result = reject_application_request(application_id, actor_name, reason, conn=conn)
                action = "avslog ansökan"
                mail_kind = "application_rejection"

            mail_id = None
            if queue_mail is not None and result.get("email"):
                mail_id = queue_mail(conn, mail_kind, application_id)
            log_admin_action(
                actor_name,
                action,
                "Beslut om kontoansökan sparat.",
                conn=conn,
                actor_account_id=actor_id,
                object_type="application",
                object_id=application_id,
            )
    except IntegrityError as exc:
        raise ValueError(
            "Beslutet kunde inte sparas. Kontrollera om ett konto för "
            "organisationen eller e-postadressen redan har skapats."
        ) from exc
    return {"status": decision, "mail_id": mail_id}


# Copyright (c) Liam Suorsa and Mika Suorsa
