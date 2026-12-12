from __future__ import annotations

from base64 import urlsafe_b64encode
from datetime import datetime, timezone
import hmac
import shutil

from cryptography.fernet import Fernet, InvalidToken
from flask import abort, current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from functions.database import (
    admin_audit_log_table, admin_saved_views_table, application_requests_table,
    certificate_imports_table, certificate_import_operations_table, companies_table,
    get_engine, pending_users_table, users_table,
)
from functions.hashing import _is_valid_hash
from functions.internal_activation import internal_activations_table
from functions.outbound_mail import mail_problem_count_query
from functions.reminder_tracking import latest_expiry_reminder_run
from services.admin_work_companies import missing_billing_count_query
from services.admin_work_people import query_is_personnummer

from .core import actor_id, csrf_token, current_admin, workspace


_PAGE_SIZE = 30
VIEWS = {
    "ansokningar": ("Obehandlade företagsansökningar", "admin_applications", {"status": "pending", "account_type": "foretagskonto"}),
    "aktivering": ("Konton som väntar på aktivering", "admin_accounts", {"status": "pending"}),
    "epost": ("Misslyckade utskick", "admin_work.mail_history", {"failed": "1"}),
    "faktura": ("Saknade fakturauppgifter", "admin_invoicing", {"missing": "yes"}),
}


def _saved() -> set[str]:
    views = admin_saved_views_table.c
    with get_engine().connect() as conn:
        return set(conn.scalars(select(views.preset).where(
            views.account_id == actor_id(), views.preset.in_(VIEWS)
        )))


def _visible_audit_entry():
    log = admin_audit_log_table.c
    return or_(log.object_type.is_(None), log.object_type != "intyg")


def home():
    pending = application_requests_table.c
    counts = {
        "ansokningar": select(func.count()).where(
            pending.status == "pending", pending.account_type == "foretagskonto",
        ),
        "aktivering": select(func.count()).select_from(pending_users_table),
        "epost": mail_problem_count_query(),
        "faktura": missing_billing_count_query(),
    }
    audit = admin_audit_log_table.c
    with get_engine().connect() as conn:
        summary = conn.execute(select(*(
            query.scalar_subquery().label(key) for key, query in counts.items()
        ))).mappings().one()
        recent = conn.execute(select(audit.admin, audit.action, audit.result, audit.created_at)
                              .where(_visible_audit_entry())
                              .order_by(audit.created_at.desc(), audit.id.desc()).limit(8)).mappings().all()
    return render_template(
        "admin_work_home.html", counts=summary, recent=recent, views=VIEWS, saved=_saved(),
    )


@workspace.route("/admin/sparade-vyer", methods=["GET", "POST"])
def saved_views():
    table = admin_saved_views_table
    if request.method == "POST":
        preset = request.form.get("preset", "")
        action = request.form.get("action")
        if preset not in VIEWS or action not in {"save", "remove"}:
            abort(400, description="Välj en tillåten arbetsvy.")
        conditions = (table.c.account_id == actor_id(), table.c.preset == preset)
        if action == "save":
            try:
                with get_engine().begin() as conn:
                    conn.execute(table.insert().values(account_id=actor_id(), preset=preset))
            except IntegrityError:
                if preset not in _saved():
                    raise
            flash("Vyn har sparats.", "success")
        else:
            with get_engine().begin() as conn:
                conn.execute(delete(table).where(*conditions))
            flash("Vyn har tagits bort från dina sparade vyer.", "success")
        return redirect(url_for("admin_work.saved_views"), code=303)
    return render_template("admin_work_saved.html", views=VIEWS, saved=_saved())


def _search_cipher() -> Fernet:
    secret = current_app.secret_key
    if isinstance(secret, str):
        secret = secret.encode()
    if not secret:
        raise RuntimeError("Administrationssessionen saknar konfigurerad nyckel.")
    admin = current_admin()
    context = f"admin-search/v1/{admin.id}/{admin.version}/{csrf_token()}"
    return Fernet(urlsafe_b64encode(hmac.digest(secret, context.encode(), "sha256")))


def _search_objects(term: str, reference: str):
    if query_is_personnummer(term) or _is_valid_hash(term):
        return render_template(
            "admin_work_search.html", error="Sök efter namn, e-post eller internt ID.",
        ), 400
    return_reference = reference or None

    def person_link(person_id: int, status: str) -> str:
        return url_for(
            "admin_work.person_detail", person_id=person_id, account_status=status,
            sokretur=return_reference, _external=False,
        )

    accts = []
    for label, table, build_link in (
        ("Aktivt konto", users_table, lambda person_id: person_link(person_id, "active")),
        (
            "Väntar på aktivering", pending_users_table,
            lambda person_id: person_link(person_id, "pending"),
        ),
    ):
        person = table.c
        account_filters = [
            person.username.icontains(term, autoescape=True),
            person.email.contains("@") & person.email.icontains(term, autoescape=True),
        ]
        if term.isascii() and term.isdecimal() and len(term) <= 9:
            account_filters.append(person.id == int(term))
        accts.append((
            label,
            select(person.id, person.username.label("label")).where(or_(*account_filters))
            .order_by(person.username, person.id),
            build_link,
        ))
    company = companies_table.c
    application = application_requests_table.c
    orgnr = term.replace("-", "").replace(" ", "")
    queries = [
        *accts,
        (
            "Företag",
            select(company.id, company.name.label("label")).where(or_(
                company.orgnr == orgnr, company.name.icontains(term, autoescape=True),
            )).order_by(company.name, company.id),
            lambda company_id: url_for(
                "admin_work.company_detail", company_id=company_id,
                sokretur=return_reference, _external=False,
            ),
        ),
        (
            "Ansökan",
            select(application.id, application.name.label("label")).where(or_(
                application.orgnr_normalized == orgnr,
                application.name.icontains(term, autoescape=True),
                application.email.contains("@") & application.email.icontains(term, autoescape=True),
                application.company_name.icontains(term, autoescape=True),
            )).order_by(application.id.desc()),
            lambda application_id: url_for(
                "admin_work.application_detail", application_id=application_id,
                sokretur=return_reference, _external=False,
            ),
        ),
    ]
    groups = []
    with get_engine().connect() as conn:
        for label, query, build_link in queries:
            matches = conn.execute(query.limit(8)).mappings().all()
            if matches:
                groups.append((label, [
                    (matched["label"], build_link(matched["id"])) for matched in matches
                ]))
    return render_template(
        "admin_work_search.html", groups=groups, term=term, searched=True,
    )


@workspace.route("/admin/sok", methods=["GET", "POST"])
def search():
    if request.method == "POST":
        term = request.form.get("q", "").strip()
        is_id = term.isascii() and term.isdecimal()
        if not (len(term) >= 2 or is_id) or len(term) > 120 or not term.isprintable():
            return render_template(
                "admin_work_search.html", error="Ange en söktext på mellan 2 och 120 tecken.",
            ), 400
        if query_is_personnummer(term) or _is_valid_hash(term):
            return _search_objects(term, "")
        reference = _search_cipher().encrypt(term.encode()).decode("ascii")
        return redirect(url_for("admin_work.search", lista=reference), code=303)
    reference = request.args.get("lista", "")
    if reference and len(reference) <= 1024:
        try:
            term = _search_cipher().decrypt(reference.encode(), ttl=3600).decode()
        except InvalidToken:
            flash("Sökningen har gått ut. Ange sökningen igen.", "warning")
        else:
            return _search_objects(term, reference)
    return render_template("admin_work_search.html")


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
