from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
import shutil

from flask import abort, flash, redirect, render_template, request, url_for
from sqlalchemy import exists, func, or_, select, union_all
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import MultiDict

from functions.admin_mail import MAIL_ERRORS, MAIL_STATES
from functions.database import (
    admin_mail_attempts_table,
    certificate_import_operations_table,
    certificate_imports_table,
    companies_table,
    company_users_table,
    get_engine,
    pending_users_table,
    supervisor_connections_table,
    user_pdfs_table,
    users_table,
)
from functions.emails import service as email_service
from functions.expiry_reminder_management import last_reminder_run
from functions.internal_activation import internal_activations_table, requeue_internal_activation

from .http import _require_admin, blueprint
from .list_context import list_reference, remember_list, restore_list


MAIL_KINDS = {
    "aktivering-standard": "Aktivering av standardkonto",
    "aterstallning-standard": "Lösenordsåterställning för standardkonto",
    "aktivering-foretag": "Aktivering av företagskonto",
    "aterstallning-foretag": "Lösenordsåterställning för företagskonto",
    "aterstallning-admin": "Återställning av administratörslösenord",
    "ansokan": "Ansökningsbeslut",
    "ansokningsbeslut": "Ansökningsbeslut",
    "ansokningsaktivering": "Aktivering efter ansökan",
    "ansokningsatkomst": "Åtkomst till befintligt konto efter ansökan",
    "ansokningsavslag": "Besked om avslag",
}
_PAGE_SIZE = 30


@blueprint.route("/admin/epost", methods=["GET", "POST"])
def admin_mail():
    attempts = admin_mail_attempts_table.c
    jobs = internal_activations_table.c
    pending = pending_users_table.c
    restored = restore_list("epost") if request.method == "GET" else None
    if restored is not None:
        filters = MultiDict(restored)
    else:
        filters = request.form if request.method == "POST" else request.args
    status = filters.get("status", "")
    if status not in MAIL_STATES:
        status = ""
    search = ""
    if restored is not None or request.method == "POST":
        search = filters.get("sok", "").strip()[:100]
    order = "aldst" if filters.get("sortering") == "aldst" else "nyast"
    only_newest = order != "aldst"
    earliest = filters.get("fran", "")
    raw_page = request.args.get("sida", type=int) if restored else None
    raw_job_page = request.args.get("jobb_sida", type=int) if restored else None
    page = max(1, min(100_000, raw_page or filters.get("sida", 1, type=int)))
    job_page = max(1, min(100_000, raw_job_page or filters.get("jobb_sida", 1, type=int)))
    attempts_query = select(admin_mail_attempts_table).order_by(
        attempts.id.desc() if only_newest else attempts.id.asc()
    )
    jobs_query = select(
        jobs.id,
        jobs.pending_user_id,
        jobs.state,
        jobs.error_code,
        jobs.attempts,
        jobs.last_attempt_at,
        jobs.next_attempt_at,
        pending.blocked,
        pending.username,
    ).outerjoin(pending_users_table, pending.id == jobs.pending_user_id)
    job_order = jobs.last_attempt_at.desc() if only_newest else jobs.last_attempt_at.asc()
    jobs_query = jobs_query.order_by(job_order.nulls_last(), jobs.id)
    if status in MAIL_STATES:
        attempts_query = attempts_query.where(attempts.state == status)
        jobs_query = jobs_query.where(jobs.state == status)
    if search:
        attempts_query = attempts_query.where(attempts.target.icontains(search, autoescape=True))
        jobs_query = jobs_query.where(
            or_(
                jobs.id.icontains(search, autoescape=True),
                pending.username.icontains(search, autoescape=True),
            )
        )
    error = None
    if earliest:
        try:
            since = datetime.combine(date.fromisoformat(earliest), time.min, timezone.utc)
        except ValueError:
            error = "Ange ett giltigt datum."
        else:
            attempts_query = attempts_query.where(attempts.created_at >= since)
            jobs_query = jobs_query.where(jobs.last_attempt_at >= since)
    outgoing, internal = [], []
    if error is None:
        with get_engine().connect() as conn:
            outgoing = (
                conn.execute(
                    attempts_query.limit(_PAGE_SIZE + 1).offset((page - 1) * _PAGE_SIZE)
                ).mappings().all()
            )
            internal = (
                conn.execute(
                    jobs_query.limit(_PAGE_SIZE + 1).offset((job_page - 1) * _PAGE_SIZE)
                ).mappings().all()
            )
    state = {
        "status": status, "sok": search, "sortering": order, "fran": earliest[:10],
        "sida": str(page), "jobb_sida": str(job_page),
    }
    list_ref = list_reference("epost") if restored == state else remember_list("epost", state)
    return render_template(
        "admin_mail.html",
        attempts=outgoing[:_PAGE_SIZE],
        internal=internal[:_PAGE_SIZE],
        page=page,
        has_next=len(outgoing) > _PAGE_SIZE,
        job_page=job_page,
        jobs_have_next=len(internal) > _PAGE_SIZE,
        list_ref=list_ref,
        status=status,
        states=MAIL_STATES,
        kinds=MAIL_KINDS,
        errors=MAIL_ERRORS,
        error=error,
        search=search,
        order=order,
        earliest=earliest,
    ), 400 if error else 200


@blueprint.post("/admin/epost/aktiveringar/<int:account_id>/ko")
def admin_mail_requeue(account_id: int):
    with get_engine().connect() as conn:
        identity = conn.scalar(
            select(pending_users_table.c.personnummer).where(pending_users_table.c.id == account_id)
        )
    if identity is None:
        abort(404)
    try:
        if not requeue_internal_activation(identity, _require_admin()):
            abort(404)
    except ValueError as exc:
        flash(str(exc), "error")
    else:
        flash("Ett nytt aktiveringsmejl har köats.", "success")
    list_ref = list_reference("epost")
    return redirect(url_for(
        "admin.admin_mail", lista=list_ref or None, _anchor="mail-jobs" if list_ref else None,
    ), code=303)


@blueprint.get("/admin/datakvalitet")
def admin_data_quality():
    pdfs = user_pdfs_table.c
    company = companies_table.c
    member = company_users_table.c
    links = supervisor_connections_table.c
    imports = certificate_imports_table.c
    users = users_table.c
    pending = pending_users_table.c
    references = union_all(select(users.email), select(pending.email)).subquery()
    counts = {
        "legacy": select(func.count()).where(
            func.length(references.c.email) == 64, ~references.c.email.contains("@")
        ),
        "conflicts": select(func.count())
        .where(
            or_(
                exists(select(users.id).where(users.personnummer == pending.personnummer)),
                exists(
                    select(users.id).where(func.lower(users.email) == func.lower(pending.email))
                ),
            )
        )
        .select_from(pending_users_table),
        "company_membership": select(func.count()).where(member.company_id.is_(None)),
        "invoicing": select(func.count()).where(
            or_(
                func.coalesce(company.invoice_address, "") == "",
                func.coalesce(company.invoice_contact, "") == "",
            )
        ),
        "pdf_owner": select(func.count())
        .select_from(user_pdfs_table)
        .where(
            ~exists(select(users.id).where(users.personnummer == pdfs.personnummer)),
            ~exists(select(pending.id).where(pending.personnummer == pdfs.personnummer)),
        ),
        "orphan_link": select(func.count())
        .select_from(supervisor_connections_table)
        .where(
            ~exists(select(users.id).where(users.personnummer == links.user_personnummer)),
            ~exists(select(pending.id).where(pending.personnummer == links.user_personnummer)),
        ),
        "import_without_pdf": select(func.count())
        .select_from(certificate_imports_table)
        .where(
            ~exists(select(pdfs.id).where(pdfs.id == imports.pdf_id)),
        ),
    }
    from course_categories import list_course_categories

    labels = dict(list_course_categories(include_inactive=True))
    with get_engine().connect() as conn:
        issues = {name: int(conn.scalar(query) or 0) for name, query in counts.items()}
        categories = conn.execute(
            select(pdfs.categories, func.count()).group_by(pdfs.categories)
        ).all()
    unknown: Counter[str] = Counter()
    for raw, amount in categories:
        for slug in set(raw.split(",")) - {""}:
            if slug not in labels:
                unknown[slug] += amount
    page = max(1, min(100_000, request.args.get("sida", 1, type=int)))
    start = (page - 1) * _PAGE_SIZE
    unknown_rows = sorted(unknown.items(), key=lambda entry: (-entry[1], entry[0]))
    return render_template(
        "admin_data_quality.html",
        issues=issues,
        unknown=unknown_rows[start : start + _PAGE_SIZE],
        unknown_count=len(unknown_rows),
        page=page,
        has_next=len(unknown_rows) > start + _PAGE_SIZE,
    )


@blueprint.get("/admin/systemstatus")
def admin_system_status():
    database = "Kontakt verifierad"
    last_activation = None
    last_mail = None
    last_import = None
    failures = 0
    reminder = None
    try:
        with get_engine().connect() as conn:
            conn.execute(select(1)).scalar_one()
            last_activation = conn.scalar(
                select(func.max(internal_activations_table.c.last_attempt_at))
            )
            last_mail = conn.scalar(select(func.max(admin_mail_attempts_table.c.finished_at)))
            last_import = conn.scalar(
                select(func.max(certificate_import_operations_table.c.created_at))
            )
            cutoff = datetime.now(timezone.utc) - timedelta(days=1)
            failures = int(
                conn.scalar(
                    select(func.count()).where(
                        admin_mail_attempts_table.c.state == "misslyckat",
                        admin_mail_attempts_table.c.finished_at >= cutoff,
                    )
                )
                or 0
            )
        reminder = last_reminder_run(scheduled_only=True)
    except SQLAlchemyError:
        database = "Kontrollen misslyckades"
    if email_service.should_disable_email_sending():
        mail = "Utskick avstängt"
    else:
        try:
            email_service.load_smtp_settings()
        except (ValueError, email_service.EmailDeliveryError):
            mail = "E-postkonfigurationen behöver kontrolleras"
        else:
            mail = "Konfiguration verifierad · serverkontakt okänd"
    statuses = [
        ("Applikation", "Svarade på begäran", None),
        ("Databas", database, None),
        (
            "PDF-skanning",
            "Programmet finns · skanningsstatus okänd"
            if shutil.which("quicksand")
            else "Skanningsprogrammet hittades inte",
            None,
        ),
        ("E-post", mail, last_mail),
        ("Aktiveringsjobb", "Försök registrerat" if last_activation else "Okänd", last_activation),
        (
            "Påminnelsejobb",
            {
                "pagar": "Pågår",
                "klar": "Slutförd",
                "delvis": "Slutförd med anmärkningar",
                "avbruten": "Avbruten",
                "misslyckad": "Misslyckad",
            }.get(reminder["status"], "Okänd")
            if reminder
            else "Okänd",
            (reminder["finished_at"] or reminder["started_at"]) if reminder else None,
        ),
        (
            "Internt intygs-API",
            "Senaste lyckade import registrerad" if last_import else "Okänd",
            last_import,
        ),
    ]
    return render_template("admin_system_status.html", statuses=statuses, failures=failures)


# Copyright (c) Liam Suorsa and Mika Suorsa
