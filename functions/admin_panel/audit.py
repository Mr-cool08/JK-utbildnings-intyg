from datetime import date, datetime, time, timedelta, timezone
import re

from flask import current_app, render_template, request
from sqlalchemy import case, or_, select

from functions.database import admin_accounts_table, admin_audit_log_table, get_engine
from functions.logging import _resolve_timezone

from .http import blueprint


_PAGE_SIZE = 35
_AREAS = {
    "administratorer": "Administratörer",
    "ansokningar": "Ansökningar",
    "konton": "Konton",
    "foretag": "Företag",
    "fakturering": "Fakturering",
    "intyg": "Intyg",
    "kategorier": "Kategorier",
    "epost": "E-post",
    "installningar": "Inställningar",
    "kopplingar": "Kopplingar",
    "avancerat": "Avancerat",
}
_REF_FIELDS = (
    "id",
    "admin_account_id",
    "administratorskonto",
    "administratörskonto",
    "administratör_id",
    "ansokan",
    "application_id",
    "pdf_id",
    "intyg",
    "konto",
    "foretag",
    "företag_id",
    "företagskonto_id",
    "standardkonto_id",
    "kategori",
    "import_id",
    "jobb",
    "installning",
    "koppling",
    "koppling_id",
    "förfrågan_id",
)
_REF = re.compile(
    r"(?:^|[,\s])(?P<label>" + "|".join(_REF_FIELDS) + r")="
    r"(?P<value>[a-zA-Z0-9:-]{1,80})(?=$|[,\s])"
)


@blueprint.route("/admin/revisionshistorik", methods=["GET", "POST"])
def admin_audit():
    criteria = request.form
    area = criteria.get("omrade", "")
    actor = criteria.get("administrator", "").strip()[:100]
    actor_account = criteria.get("administratorkonto", request.args.get("administratorkonto", ""))
    action = criteria.get("atgard", "").strip()[:100]
    target = criteria.get("post", "").strip()[:80]
    account_ref = request.args.get("konto", "")
    if not target and re.fullmatch(r"(?:aktiv|vantande):\d{1,9}", account_ref):
        target = account_ref
    start = criteria.get("fran", "")
    end = criteria.get("till", "")
    order = "aldst" if criteria.get("sortering") == "aldst" else "nyast"
    page = max(1, min(100000, criteria.get("sida", 1, type=int)))
    audit = admin_audit_log_table.c
    classified = case(
        (audit.action.ilike("%administratör%"), "administratorer"),
        (audit.action.ilike("%ansök%"), "ansokningar"),
        (audit.action.ilike("%kategori%"), "kategorier"),
        (audit.action.ilike("%inställning%"), "installningar"),
        (audit.action.ilike("%koppling%"), "kopplingar"),
        (audit.action.ilike("%avancerat%") | audit.details.startswith("tabell="), "avancerat"),
        (audit.action.ilike("%aktiveringsmejl%") | audit.action.ilike("%återställning%"), "epost"),
        (audit.action.ilike("%intyg%") | audit.action.ilike("%pdf%"), "intyg"),
        (audit.action.ilike("%fakturaunderlag%"), "fakturering"),
        (audit.action.ilike("%företag%"), "foretag"),
        (audit.action.ilike("%konto%") | audit.action.ilike("%e-posthash%"), "konton"),
        else_="",
    )
    query = select(
        audit.admin,
        audit.admin_account_id,
        audit.admin_account_username,
        audit.action,
        audit.details,
        audit.created_at,
        classified.label("area"),
    )
    if area in _AREAS:
        query = query.where(classified == area)
    error = None
    if actor_account == "aldre":
        query = query.where(audit.admin_account_id.is_(None))
    elif actor_account:
        if re.fullmatch(r"[1-9]\d{0,9}", actor_account, re.ASCII) and int(actor_account) <= 2_147_483_647:
            query = query.where(audit.admin_account_id == int(actor_account))
        else:
            error = "Välj ett giltigt administratörskonto."
    if actor:
        query = query.where(or_(
            audit.admin.icontains(actor, autoescape=True),
            audit.admin_account_username.icontains(actor, autoescape=True),
        ))
    if action:
        query = query.where(audit.action.icontains(action, autoescape=True))
    if target:
        conditions = []
        for field in _REF_FIELDS:
            pair = f"{field}={target}"
            conditions.extend(
                (
                    audit.details.contains(pair + ",", autoescape=True),
                    audit.details.endswith(pair, autoescape=True),
                )
            )
        query = query.where(or_(*conditions))
    try:
        start_day = date.fromisoformat(start) if start else None
        end_day = date.fromisoformat(end) if end else None
        if start_day and end_day and start_day > end_day:
            raise ValueError
        local_zone = _resolve_timezone(current_app.config.get("APP_TIMEZONE", "Europe/Stockholm"))
        if start_day:
            start_at = datetime.combine(start_day, time.min, local_zone)
            query = query.where(audit.created_at >= start_at.astimezone(timezone.utc))
        if end_day:
            end_at = datetime.combine(end_day + timedelta(days=1), time.min, local_zone)
            query = query.where(audit.created_at < end_at.astimezone(timezone.utc))
    except (ValueError, OverflowError):
        error = "Ange en giltig tidsperiod."

    entries = []
    has_next = False
    accounts = admin_accounts_table.c
    with get_engine().connect() as conn:
        admin_accounts = conn.execute(
            select(accounts.id, accounts.username, accounts.display_name, accounts.active)
            .order_by(accounts.display_name, accounts.username, accounts.id)
        ).mappings().all()
        if error is None:
            order_by = (
                (audit.created_at.asc(), audit.id.asc())
                if order == "aldst"
                else (audit.created_at.desc(), audit.id.desc())
            )
            rows = (
                conn.execute(
                    query.order_by(*order_by)
                    .limit(_PAGE_SIZE + 1)
                    .offset((page - 1) * _PAGE_SIZE)
                )
                .mappings()
                .all()
            )
        else:
            rows = []
    if rows:
        for row in rows[:_PAGE_SIZE]:
            records = [
                match["value"]
                for match in _REF.finditer(row.details or "")
                if not re.fullmatch(r"\d{10}|\d{12}", match["value"])
            ]
            entries.append(
                {
                    "admin": row.admin,
                    "admin_account_id": row.admin_account_id,
                    "admin_account_username": row.admin_account_username,
                    "action": row.action,
                    "created_at": row.created_at,
                    "area": _AREAS.get(row.area, "Övrigt"),
                    "references": records,
                }
            )
        has_next = len(rows) > _PAGE_SIZE
    return render_template(
        "admin_audit.html",
        entries=entries,
        has_next=has_next,
        page=page,
        error=error,
        areas=_AREAS,
        area=area,
        actor=actor,
        actor_account=actor_account,
        admin_accounts=admin_accounts,
        action=action,
        target=target,
        start=start,
        end=end,
        order=order,
    ), 400 if error else 200


# Copyright (c) Liam Suorsa and Mika Suorsa
