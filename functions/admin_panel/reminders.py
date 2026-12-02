from __future__ import annotations

from datetime import date, timedelta
import logging

from flask import abort, flash, redirect, render_template, request, url_for
from werkzeug.datastructures import MultiDict

from course_categories import list_course_categories
from functions.admin_certificates import (
    CertificateInputError,
    get_admin_certificate,
    list_admin_certificates,
)
from functions.emails.service import should_disable_email_sending
from functions.expiry_reminder_management import (
    MAX_REMINDER_MONTHS,
    get_reminder_override,
    last_reminder_run,
    save_reminder_settings,
)
from scripts import send_expiry_reminders

from .certificates import _date
from .http import _require_admin, blueprint
from .list_context import list_reference, remember_list, restore_list


logger = logging.getLogger(__name__)
_RUN_STATUSES = {
    "pagar": "Pågår",
    "klar": "Slutförd",
    "delvis": "Slutförd med uppföljning",
    "avbruten": "Avbruten",
    "misslyckad": "Misslyckad",
}


@blueprint.route("/admin/paminnelser", methods=["GET", "POST"])
def admin_reminders():
    _require_admin()
    saved = restore_list("paminnelser") if request.method == "GET" else None
    if saved is not None:
        source = MultiDict(saved)
    else:
        source = request.form if request.method == "POST" else request.args
    filters = {
        name: source.get(name, "").strip()[:160]
        for name in (
            "sok",
            "foretag",
            "kategori",
            "giltighet_fran",
            "giltighet_till",
            "status",
        )
    }
    if request.method == "GET" and saved is None:
        filters.update(sok="", foretag="")
    if filters["status"] not in {"alla", "utgangna", "utan-giltighet"}:
        filters["status"] = "kommande"
    filters["sortering"] = "giltighet"
    requested_page = request.args.get("sida", type=int) if saved else None
    source_page = requested_page or source.get("sida", 1, type=int)
    page = max(1, min(100_000, source_page))
    today = date.today()
    override = get_reminder_override()
    try:
        months = override.months if override else send_expiry_reminders._get_reminder_months()
        env_error = ""
    except ValueError:
        months = 6
        env_error = (
            "Miljöns framförhållning är ogiltig. Spara en giltig inställning för att fortsätta."
        )
    paused = bool(override and override.paused)
    enabled = send_expiry_reminders._reminders_enabled() and not should_disable_email_sending()
    cutoff = send_expiry_reminders._add_months_to_date(today, months)
    queries = filters.copy()
    status_code = 200
    try:
        after = _date(filters["giltighet_fran"])
        before = _date(filters["giltighet_till"])
        if after and before and after > before:
            raise CertificateInputError("Från-datum får inte vara senare än till-datum.")
        if filters["status"] == "kommande":
            queries.update(
                giltighet_fran=max(after or today, today).isoformat(),
                giltighet_till=min(before or cutoff, cutoff - timedelta(days=1)).isoformat(),
            )
        rows, has_next = list_admin_certificates(queries, page)
    except CertificateInputError as exc:
        flash(str(exc), "error")
        rows, has_next = [], False
        status_code = 400

    prepared = []
    current_period = today.strftime("%Y-%m")
    for row in rows:
        address = send_expiry_reminders._normalize_delivery_email(row.recipient_email)
        can_send = (
            enabled
            and not paused
            and not env_error
            and row.active_account_id
            and not row.recipient_blocked
            and row.expires_on
            and today <= row.expires_on < cutoff
            and row.last_expiry_reminder_month != current_period
        )
        prepared.append(
            {
                "id": row.id,
                "filename": row.filename,
                "recipient": row.recipient,
                "account_active": row.active_account_id,
                "account_blocked": row.recipient_blocked,
                "company": row.company,
                "categories": row.categories,
                "expires_on": row.expires_on,
                "last_sent": row.most_recent_acceptance or row.last_expiry_reminder_sent_at,
                "valid_address": bool(address),
                "can_send": can_send,
            }
        )
    state = {**filters, "sida": str(page)}
    list_ref = (
        list_reference("paminnelser") if saved == state else remember_list("paminnelser", state)
    )
    return render_template(
        "admin_reminders.html",
        rows=prepared,
        filters=filters,
        page=page,
        has_next=has_next,
        list_ref=list_ref,
        categories=list_course_categories(include_inactive=True),
        last_run=last_reminder_run(),
        run_statuses=_RUN_STATUSES,
        enabled=enabled,
        paused=paused,
        months=months,
        max_months=MAX_REMINDER_MONTHS,
        env_error=env_error,
    ), status_code


@blueprint.post("/admin/paminnelser/installningar")
def admin_reminder_settings():
    admin = _require_admin()
    try:
        save_reminder_settings(
            request.form.get("manader", 0, type=int),
            request.form.get("pausad") == "ja",
            admin,
        )
    except ValueError as exc:
        flash(str(exc), "error")
    else:
        flash("Inställningarna för repetitionspåminnelser har sparats.")
    return redirect(url_for(
        "admin.admin_reminders", lista=list_reference("paminnelser") or None,
    ), code=303)


@blueprint.post("/admin/paminnelser/<int:pdf_id>/skicka")
def admin_send_reminder(pdf_id: int):
    admin = _require_admin()
    if not 1 <= pdf_id <= 2_147_483_647 or get_admin_certificate(pdf_id) is None:
        abort(404)
    if request.form.get("bekrafta") != "ja":
        flash("Bekräfta att påminnelsen ska skickas.", "error")
    elif should_disable_email_sending():
        flash("E-postutskick är avstängda i miljön.", "error")
    elif not send_expiry_reminders._reminders_enabled():
        flash("Repetitionspåminnelser är avstängda i miljön.", "error")
    else:
        try:
            result = send_expiry_reminders.run_expiry_reminder_job(
                certificate_id=pdf_id, admin=admin
            )
        except Exception as exc:
            logger.error(
                "Påminnelse för intyg %s kunde inte slutföras (%s)", pdf_id, type(exc).__name__
            )
            flash("Påminnelsen kunde inte slutföras. Se körningsstatus för uppföljning.", "error")
        else:
            if result.busy:
                flash("En påminnelsekörning pågår. Försök igen när körningen är klar.", "error")
            elif result.paused:
                flash("Repetitionspåminnelser är avstängda.", "error")
            elif result.skipped_current_month or result.skipped_duplicate_guard:
                flash("Intyget har redan en aktuell påminnelse.")
            elif not result.candidate_certificates:
                flash("Intyget har ingen aktuell påminnelse att skicka.")
            elif result.updated_certificates:
                flash("Påminnelsen har godkänts av e-postservern.")
            else:
                flash("Påminnelsen kunde inte skickas till alla mottagare.", "error")
    return redirect(url_for(
        "admin.admin_reminders", lista=list_reference("paminnelser") or None,
    ), code=303)


# Copyright (c) Liam Suorsa and Mika Suorsa
