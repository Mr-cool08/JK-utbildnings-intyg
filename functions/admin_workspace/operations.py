from __future__ import annotations

from datetime import datetime, timezone
import shutil

from flask import render_template, request
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError

from functions import visitor_stats
from functions.database import (
    active_accounts_table, admin_audit_log_table, application_requests_table,
    certificate_imports_table, certificate_import_operations_table, companies_table,
    daily_visitors_table, get_engine, pending_users_table, user_pdfs_table, users_table,
)
from functions.internal_activation import internal_activations_table
from functions.outbound_mail import mail_problem_count_query
from functions.reminder_tracking import latest_expiry_reminder_run
from services.admin_work_companies import missing_billing_count_query

from .core import workspace


_PAGE_SIZE = 30
_FOLLOW_UP_LINKS = {
    "ansokningar": (
        "Obehandlade företagsansökningar", "admin_applications",
        {"status": "pending", "account_type": "foretagskonto"},
    ),
    "aktivering": (
        "Konton som väntar på aktivering", "admin_accounts", {"status": "pending"},
    ),
    "epost": ("Misslyckade utskick", "admin_work.mail_history", {"failed": "1"}),
    "faktura": ("Saknade fakturauppgifter", "admin_invoicing", {"missing": "yes"}),
}


def _visible_audit_entry():
    log = admin_audit_log_table.c
    return or_(log.object_type.is_(None), log.object_type != "intyg")


def home():
    pending = application_requests_table.c
    visits = daily_visitors_table.c
    counts = {
        "active": select(func.count()).where(
            active_accounts_table.c.expires_at > visitor_stats.now(),
        ),
        "visitors": select(func.coalesce(func.sum(visits.visitors), 0)).where(
            visits.day == visitor_stats.today(),
        ),
        "users": select(func.count()).select_from(users_table),
        "companies": select(func.count()).select_from(companies_table),
        "certificates": select(func.count()).select_from(user_pdfs_table),
        "ansokningar": select(func.count()).where(
            pending.status == "pending", pending.account_type == "foretagskonto",
        ),
        "aktivering": select(func.count()).select_from(pending_users_table),
        "epost": mail_problem_count_query(),
        "faktura": missing_billing_count_query(),
    }
    with get_engine().connect() as conn:
        summary = conn.execute(select(*(
            query.scalar_subquery().label(key) for key, query in counts.items()
        ))).mappings().one()
    return render_template(
        "admin_work_home.html", counts=summary, follow_up_links=_FOLLOW_UP_LINKS,
        activity_minutes=visitor_stats.ACTIVITY_MINUTES,
    )


@workspace.get("/admin/historik")
def audit():
    log = admin_audit_log_table.c
    page = max(1, min(100_000, request.args.get("sida", default=1, type=int)))
    actor = request.args.get("aktor", type=int)
    object_id = request.args.get("post", type=int)
    kind = request.args.get("typ", "")[:40]
    query = select(
        log.id, log.admin_id, log.admin, log.action, log.created_at,
        log.object_type, log.object_id, log.result,
    ).where(_visible_audit_entry())
    if actor is not None:
        query = query.where(log.admin_id == actor)
    if object_id is not None:
        query = query.where(log.object_id == object_id)
    if kind:
        query = query.where(log.object_type == kind)
    query = query.order_by(log.id.desc()).offset((page - 1) * _PAGE_SIZE).limit(_PAGE_SIZE + 1)
    with get_engine().connect() as conn:
        rows = conn.execute(query).mappings().all()
    return render_template(
        "admin_work_audit.html", rows=rows[:_PAGE_SIZE], has_more=len(rows) > _PAGE_SIZE,
        page=page, actor=actor, object_id=object_id, kind=kind,
    )


def system_status():
    available = True
    latest = None
    imports = None
    try:
        with get_engine().connect() as conn:
            conn.execute(select(1)).scalar_one()
            imports = conn.scalar(select(func.max(certificate_import_operations_table.c.created_at)))
        latest = latest_expiry_reminder_run(scheduled_only=True)
    except SQLAlchemyError:
        available = False
    return render_template(
        "admin_work_status.html", observed=datetime.now(timezone.utc), available=available,
        latest=latest, imports=imports, scanner=bool(shutil.which("quicksand")),
    )


@workspace.get("/admin/integrationer")
def integration():
    if "intyg" in request.args:
        return render_template(
            "admin_work_error.html", message="Åtgärden är inte längre tillgänglig."
        ), 410
    jobs = internal_activations_table.c
    with get_engine().connect() as conn:
        imports = conn.scalar(select(func.count()).select_from(certificate_imports_table))
        failures = conn.scalar(select(func.count()).where(jobs.state == "misslyckat"))
    return render_template(
        "admin_work_integration.html", imports=imports, failed_activations=failures,
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
