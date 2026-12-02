from datetime import date, timedelta

from sqlalchemy import func, select

from functions.admin_certificates import EXPIRING_WITHIN_DAYS
from functions.database import (
    admin_audit_log_table,
    admin_mail_attempts_table,
    application_requests_table,
    companies_table,
    get_engine,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_link_requests_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.internal_activation import internal_activations_table


def load_admin_overview(today: date) -> tuple[dict[str, int], list]:
    pdfs = user_pdfs_table.c
    counts = {
        "standard_active": select(func.count()).select_from(users_table),
        "standard_pending": select(func.count()).select_from(pending_users_table),
        "company_accounts": select(func.count()).select_from(supervisors_table),
        "companies": select(func.count()).select_from(companies_table),
        "certificates": select(func.count()).select_from(user_pdfs_table),
        "applications": select(func.count()).where(
            application_requests_table.c.status == "pending"
        ),
        "private_pending": select(func.count()).where(pending_users_table.c.blocked.is_(False)),
        "company_pending": select(func.count()).select_from(pending_supervisors_table),
        "company_requests": select(func.count()).select_from(supervisor_link_requests_table),
        "organization_requests": select(func.count()).where(
            organization_link_requests_table.c.status == "pending"
        ),
        "expiring": select(func.count()).where(
            pdfs.expires_on.between(today, today + timedelta(days=EXPIRING_WITHIN_DAYS))
        ),
        "expired": select(func.count()).where(pdfs.expires_on < today),
        "failed_activations": select(func.count()).where(
            internal_activations_table.c.state == "misslyckat"
        ),
        "failed_mail": select(func.count()).where(
            admin_mail_attempts_table.c.state == "misslyckat"
        ),
        "blocked_active": select(func.count()).where(users_table.c.blocked.is_(True)),
        "blocked_pending": select(func.count()).where(pending_users_table.c.blocked.is_(True)),
    }
    audit = admin_audit_log_table.c
    with get_engine().connect() as conn:
        summary = (
            conn.execute(
                select(*[query.scalar_subquery().label(key) for key, query in counts.items()])
            )
            .mappings()
            .one()
        )
        metrics = {key: int(summary[key]) for key in counts}
        recent = (
            conn.execute(
                select(audit.admin, audit.admin_account_username, audit.action, audit.created_at)
                .order_by(audit.created_at.desc(), audit.id.desc())
                .limit(8)
            )
            .mappings()
            .all()
        )
    return metrics, list(recent)


# Copyright (c) Liam Suorsa and Mika Suorsa
