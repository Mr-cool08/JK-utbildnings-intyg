from __future__ import annotations

from typing import Any

from sqlalchemy import DateTime, cast, func, literal, null, select, union_all

from functions.admin import log_admin_action
from functions.company_administration import LINK_REASONS, company_email_references
from functions.database import (
    companies_table,
    company_users_table,
    get_engine,
    organization_link_requests_table,
    pending_users_table,
    supervisor_link_request_history_table,
    supervisor_link_requests_table,
    users_table,
)
from functions.private_account_lock import lock_private_account_writes
from functions.link_request_history import close_supervisor_link_requests


LINK_REQUEST_STATUS = {
    "pending": "Väntar på beslut",
    "approved": "Godkänd",
    "rejected": "Avslagen",
    "cancelled": "Avbruten",
}


def _supervisor_requests(table, *, history: bool):
    return select(
        table.c.id.label("id"), literal("foretag").label("kind"),
        (table.c.status if history else literal("pending")).label("status"),
        func.coalesce(users_table.c.username, pending_users_table.c.username, "Konto saknas").label("username"),
        users_table.c.id.label("user_id"),
        table.c.created_at.label("created_at"),
        (table.c.handled_at if history else cast(null(), DateTime(timezone=True))).label("handled_at"),
        (table.c.handled_by if history else null()).label("actor"),
        null().label("orgnr"), table.c.supervisor_email.label("company_reference"),
    ).select_from(
        table.outerjoin(users_table, users_table.c.personnummer == table.c.user_personnummer).outerjoin(
            pending_users_table, pending_users_table.c.personnummer == table.c.user_personnummer
        )
    )


def list_admin_link_requests(
    status: str, username: str, orgnr: str, sort: str, page: int, *, page_size: int = 25,
) -> tuple[list[dict[str, Any]], bool]:
    org_requests = organization_link_requests_table
    organizations = select(
        org_requests.c.id.label("id"), literal("organisation").label("kind"),
        org_requests.c.status.label("status"), org_requests.c.user_name.label("username"),
        users_table.c.id.label("user_id"), org_requests.c.created_at, org_requests.c.handled_at,
        func.coalesce(org_requests.c.handled_by_admin, org_requests.c.handled_by_supervisor_email).label("actor"),
        org_requests.c.orgnr_normalized.label("orgnr"), null().label("company_reference"),
    ).outerjoin(users_table, users_table.c.personnummer == org_requests.c.user_personnummer)
    records = union_all(
        _supervisor_requests(supervisor_link_requests_table, history=False),
        _supervisor_requests(supervisor_link_request_history_table, history=True),
        organizations,
    ).subquery()
    filtered = select(records)
    if status in LINK_REQUEST_STATUS:
        filtered = filtered.where(records.c.status == status)
    if username:
        filtered = filtered.where(func.lower(records.c.username).contains(username.lower(), autoescape=True))
    order = records.c.created_at.asc() if sort == "oldest" else records.c.created_at.desc()
    with get_engine().connect() as conn:
        orgs = {row.orgnr: (row.id, row.name) for row in conn.execute(
            select(companies_table.c.id, companies_table.c.orgnr, companies_table.c.name)
        )}
        account_references = {
            reference: (row.orgnr, row.name)
            for row in conn.execute(select(
                company_users_table.c.email, company_users_table.c.name, companies_table.c.orgnr,
            ).join(
                companies_table, company_users_table.c.company_id == companies_table.c.id
            ).where(company_users_table.c.role == "foretagskonto"))
            for reference in company_email_references(row.email)
        }
        if orgnr:
            normalized = orgnr.replace("-", "").replace(" ", "")
            filtered = filtered.where(
                records.c.orgnr.contains(normalized, autoescape=True)
                | records.c.company_reference.in_(tuple(
                    reference for reference, (organization, _) in account_references.items()
                    if normalized in organization
                ))
            )
        rows = conn.execute(filtered.order_by(
            order, records.c.kind, records.c.id.desc(),
        ).limit(page_size + 1).offset((page - 1) * page_size)).mappings().all()

    output = []
    for row in rows[:page_size]:
        account_org, account_name = account_references.get(row["company_reference"], ("", ""))
        organization = row["orgnr"] or account_org
        company = orgs.get(organization)
        actor = row["actor"]
        if actor and row["kind"] == "organisation" and row["status"] != "cancelled":
            actor = account_references.get(actor, ("", "Företagskonto"))[1]
        if actor == "Standardkonto":
            actor = row["username"]
        output.append({
            "id": row["id"], "kind": row["kind"], "status": row["status"],
            "username": row["username"], "user_id": row["user_id"], "orgnr": organization,
            "company_id": company[0] if company else None, "company_name": company[1] if company else "",
            "created_at": row["created_at"], "handled_at": row["handled_at"], "actor": actor,
            "initiator": account_name or "Företagskonto" if row["kind"] == "foretag" else row["username"],
        })
    return output, len(rows) > page_size


def cancel_admin_link_request(kind: str, request_id: int, *, admin: str, reason: str) -> None:
    if reason not in LINK_REASONS:
        raise ValueError("Välj en motivering för att avbryta förfrågan.")
    if kind not in {"foretag", "organisation"}:
        raise ValueError("Ogiltig typ av kopplingsförfrågan.")
    table = supervisor_link_requests_table if kind == "foretag" else organization_link_requests_table
    with get_engine().begin() as conn:
        identity = conn.scalar(select(table.c.user_personnummer).where(table.c.id == request_id))
        if identity is None:
            raise ValueError("Förfrågan finns inte längre.")
        lock_private_account_writes(conn, identity)
        if kind == "foretag":
            closed = close_supervisor_link_requests(
                conn, table.c.id == request_id, status="cancelled", actor=admin
            )
        else:
            closed = conn.execute(table.update().where(
                table.c.id == request_id, table.c.status == "pending",
            ).values(status="cancelled", handled_by_admin=admin, handled_at=func.now())).rowcount
        if not closed:
            raise ValueError("Förfrågan har redan hanterats.")
        log_admin_action(
            admin, "avbröt kopplingsförfrågan",
            f"typ={kind}, förfrågan_id={request_id}, motivering={LINK_REASONS[reason]}", conn=conn,
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
