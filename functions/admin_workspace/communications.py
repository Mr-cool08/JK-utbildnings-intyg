from __future__ import annotations

import logging
import re
from typing import Any

from flask import abort, current_app, flash, redirect, render_template, request, url_for
from itsdangerous import BadData, URLSafeTimedSerializer
from sqlalchemy.exc import SQLAlchemyError

from functions import internal_activation, outbound_mail
from functions.admin import log_admin_action
from functions.database import get_engine
from functions.emails.service import build_app_url
from functions.reminder_tracking import latest_expiry_reminder_run, save_reminder_months
from functions.security import validate_csrf_token
from scripts.send_expiry_reminders import (
    ReminderConfigurationError,
    ReminderJobResult,
    ReminderSelectionChanged,
    parse_reminder_months,
    preview_expiry_reminder_job,
    run_expiry_reminder_job,
)

from .core import actor_id, actor_name, csrf_token, local_admin_time, workspace


logger = logging.getLogger(__name__)
CONFIRMATION_SECONDS = 600
ACTIVATION_LABELS = {
    "koat": "Köat",
    "skickar": "Sändning pågår",
    "osakert": "Osäkert utfall",
    "accepterat_av_smtp": "Accepterat av e-postservern",
    "ej_aktuellt": "Inte längre aktuellt",
    "misslyckat": "Misslyckat",
}
ACTIVATION_ERRORS = {
    **outbound_mail.ERROR_REASONS,
    "smtp_avstangt": "E-postutskick är avstängda i driftmiljön.",
    "aktiveringslank_utgangen": "Aktiveringslänken har gått ut.",
    "utganget": "Aktiveringslänken har gått ut.",
    "internt_fel": "Aktiveringsutskicket kunde inte förberedas.",
}
MAIL_AUDIT_RESULTS = {
    "queued": "köat",
    "running": "pågår",
    "accepted": "accepterat",
    "failed": "misslyckat",
    "uncertain": "osäkert",
    "disabled": "avstängt",
    "obsolete": "inaktuellt",
    "changed": "ändrat",
}


def _confirmation_key() -> bytes:
    secret = current_app.secret_key
    if not secret:
        raise RuntimeError("Applikationen saknar sessionsnyckel.")
    return secret.encode() if isinstance(secret, str) else secret


def public_mail_url(endpoint: str, **values: Any) -> str:
    return build_app_url(url_for(endpoint, **values))


def _positive_id(value: str | None) -> int | None:
    if value is not None and re.fullmatch(r"[1-9][0-9]{0,9}", value):
        parsed = int(value)
        if parsed <= 2_147_483_647:
            return parsed
    return None


def _filters(history: str) -> dict[str, Any]:
    filters: dict[str, Any] = {"page": min(_positive_id(request.args.get("page")) or 1, 100000)}
    if request.args.get("failed") == "1" or request.args.get("status") == "failed":
        filters["failed"] = "1"
    fields = ("object_id", "activated_user_id") if history == "activation" else ("object_id",)
    for field in fields:
        value = _positive_id(request.args.get(field))
        if value is not None:
            filters[field] = value
    if history == "activation":
        return filters
    kind = request.args.get("kind")
    if kind in outbound_mail.KIND_LABELS:
        filters["kind"] = kind
    scope = request.args.get("scope")
    if scope in {"application", "organization"}:
        filters["scope"] = scope
    return filters


def _activation_item(item: internal_activation.ActivationHistoryItem) -> dict[str, Any]:
    object_label = f"Aktiveringsjobb {item.id[:8]}"
    if item.pending_user_id is not None:
        object_label = f"Väntande privatkonto #{item.pending_user_id}"
    elif item.activated_user_id is not None:
        object_label = f"Privatkonto #{item.activated_user_id}"
    return {
        "id": item.id,
        "kind": "internal_activation",
        "kind_label": "Aktivering av privatkonto",
        "object_label": object_label,
        "recipient": item.recipient,
        "created_at": item.queued_at,
        "last_attempt_at": item.last_attempt_at,
        "status": item.status,
        "status_label": ACTIVATION_LABELS.get(item.status, "Okänt"),
        "error": (
            ACTIVATION_ERRORS.get(item.error_code, "Aktiveringsutskicket kunde inte slutföras.")
            if item.error_code
            else None
        ),
        "attempts": item.attempts,
        "version": item.version,
        "recipient_version": item.recipient_version,
        "retryable": item.retryable,
    }


def _render_history(history: str):
    filters = _filters(history)
    common = {"page": filters["page"], "failed_only": "failed" in filters}
    if history == "activation":
        activation_rows, total = internal_activation.list_activation_history(
            **common,
            pending_user_id=filters.get("object_id"),
            activated_user_id=filters.get("activated_user_id"),
        )
        rows = [_activation_item(row) for row in activation_rows]
    else:
        rows, total = outbound_mail.list_mail_history(
            **common,
            object_id=filters.get("object_id"),
            kind=filters.get("kind"),
            scope=filters.get("scope"),
        )
    pages = max(1, (total + outbound_mail.PAGE_SIZE - 1) // outbound_mail.PAGE_SIZE)
    if filters["page"] > pages:
        endpoint = (
            "admin_work.activation_history"
            if history == "activation"
            else "admin_work.mail_history"
        )
        return redirect(url_for(endpoint, **{**filters, "page": pages}))
    return render_template(
        "admin_work_mail.html",
        history=history,
        rows=rows,
        total=total,
        page=filters["page"],
        pages=pages,
        failed_only=common["failed_only"],
        object_id=filters.get("object_id"),
        activated_user_id=filters.get("activated_user_id"),
        kind=filters.get("kind"),
        kinds=outbound_mail.KIND_LABELS,
        scope=filters.get("scope"),
        history_query=filters,
        csrf_token=csrf_token(),
        batch_limit=outbound_mail.MAX_BATCH_SIZE,
        format_time=local_admin_time,
        admin_section="admin_work.mail_history",
    )


@workspace.get("/admin/utskick")
def mail_history():
    return _render_history("mail")


@workspace.get("/admin/utskick/aktiveringsko")
def activation_history():
    return _render_history("activation")


def _require_post():
    if not validate_csrf_token():
        abort(400, description="Formuläret har löpt ut. Ladda om sidan och försök igen.")
    history = request.form.get("history", "mail")
    if history not in {"mail", "activation"}:
        abort(400, description="Ogiltig utskickshistorik.")
    return history


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_confirmation_key(), salt="admin-mail-retry")


def _render_retry(history: str, *, status_code: int = 200, **values: Any):
    return render_template(
        "admin_work_mail_retry.html",
        history=history,
        history_query=_filters(history),
        csrf_token=csrf_token(),
        format_time=local_admin_time,
        admin_section="admin_work.mail_history",
        **values,
    ), status_code


def _retry_candidates(history: str, selections: list[str]) -> list[dict[str, Any]]:
    if history == "activation":
        ids = [value for value in selections if re.fullmatch(r"[0-9a-f]{32}", value)]
        if len(ids) != len(selections):
            raise ValueError("Urvalet innehåller en ogiltig aktiveringspost.")
        return [
            _activation_item(item)
            for item in internal_activation.activation_retry_candidates(
                ids, confirmation_key=_confirmation_key()
            )
        ]
    numeric = [_positive_id(value) for value in selections]
    if any(value is None for value in numeric):
        raise ValueError("Urvalet innehåller en ogiltig utskickspost.")
    return outbound_mail.mail_retry_candidates(
        [value for value in numeric if value is not None], confirmation_key=_confirmation_key()
    )


@workspace.post("/admin/utskick/forhandsgranska")
def mail_retry_preview():
    history = _require_post()
    selections = list(dict.fromkeys(request.form.getlist("selected")))
    if not selections or len(selections) > outbound_mail.MAX_BATCH_SIZE:
        return _render_retry(
            history,
            rows=[],
            confirmation=None,
            status_code=400,
            error=f"Markera mellan 1 och {outbound_mail.MAX_BATCH_SIZE} utskick.",
        )
    try:
        rows = _retry_candidates(history, selections)
    except ValueError as exc:
        return _render_retry(history, rows=[], confirmation=None, error=str(exc), status_code=400)
    if len(rows) != len(selections):
        return _render_retry(
            history,
            rows=rows,
            confirmation=None,
            status_code=409,
            error="En eller flera poster i urvalet saknas. Öppna historiken och välj igen.",
        )
    snapshot = [
        (
            str(row["id"]),
            row.get("version", row["attempts"]),
            row.get("recipient_version"),
            row["retryable"],
        )
        for row in rows
    ]
    confirmation = None
    if any(row["retryable"] for row in rows):
        confirmation = _serializer().dumps(
            {"actor": actor_id(), "history": history, "selection": snapshot}
        )
    return _render_retry(history, rows=rows, confirmation=confirmation)


@workspace.post("/admin/utskick/aterforsok")
def mail_retry_apply():
    history = _require_post()
    try:
        confirmed = _serializer().loads(
            request.form.get("confirmation", ""), max_age=CONFIRMATION_SECONDS
        )
    except BadData:
        confirmed = {}
    selection = confirmed.get("selection")
    if (
        confirmed.get("actor") != actor_id()
        or confirmed.get("history") != history
        or not selection
        or len(selection) > outbound_mail.MAX_BATCH_SIZE
    ):
        return _render_retry(
            history,
            results=[],
            status_code=409,
            error="Bekräftelsen gäller inte längre. Förhandsgranska urvalet igen.",
        )
    rows = {
        str(row["id"]): row for row in _retry_candidates(history, [item[0] for item in selection])
    }
    results = []
    for job_id, version, recipient_version, eligible in selection:
        row = rows.get(job_id, {"kind_label": "Utskick", "object_label": f"Post #{job_id[:8]}"})
        if not eligible or not row.get("retryable"):
            message = "Posten kan inte återförsökas med det bekräftade urvalet."
        else:
            try:
                message = _apply_retry(history, job_id, version, recipient_version)
            except SQLAlchemyError as exc:
                logger.warning(
                    "Utskicksåtgärden %s kunde inte slutföras (%s).", job_id, type(exc).__name__
                )
                message = "Utfallet kunde inte registreras. Läs aktuell status i historiken."
        results.append({"row": row, "message": message})
    return _render_retry(history, results=results)


def _apply_retry(history: str, job_id: str, version: int, recipient_version: str | None) -> str:
    if history == "activation":
        return internal_activation.retry_activation_attempt(
            job_id,
            version,
            actor_name(),
            expected_recipient_version=recipient_version,
            confirmation_key=_confirmation_key(),
        )
    outcome = outbound_mail.dispatch_mail(
        int(job_id),
        public_mail_url,
        expected_attempts=version,
        expected_recipient=recipient_version,
        confirmation_key=_confirmation_key(),
    )
    log_admin_action(
        actor_name(),
        "begärde återförsök av utskick",
        "Administratören bekräftade utskicksurvalet.",
        object_type="utskick",
        object_id=int(job_id),
        result=MAIL_AUDIT_RESULTS[outcome.state],
    )
    return outcome.message


def _render_reminders(
    *,
    result: ReminderJobResult | None = None,
    error: str | None = None,
    status_code: int = 200,
):
    preview: dict[str, Any]
    try:
        selection = preview_expiry_reminder_job(confirmation_key=_reminder_confirmation_key())
        preview = {
            "reminder_months": selection.reminder_months,
            "cutoff_date": selection.cutoff_date,
            "candidate_certificates": selection.candidate_certificates,
            "skipped_current_month": selection.skipped_current_month,
            "skipped_duplicate_guard": selection.skipped_duplicate_guard,
            "total_recipients": selection.total_recipients,
            "confirmation": selection.confirmation,
            "confirmed_recipients": len(selection.confirmation_recipients),
            "manual_block_reason": selection.manual_block_reason,
        }
    except ReminderConfigurationError:
        preview = {"manual_block_reason": "Påminnelsejobbets driftinställningar behöver rättas."}
    return render_template(
        "admin_work_reminder.html",
        latest=latest_expiry_reminder_run(),
        preview=preview,
        csrf_token=csrf_token(),
        format_time=local_admin_time,
        admin_section="admin_work.reminders",
        result=result,
        error=error,
    ), status_code


def _reminder_confirmation_key() -> bytes:
    return _confirmation_key() + f":reminders:{actor_id()}".encode()


@workspace.get("/admin/paminnelser")
def reminders():
    if "certificate_id" in request.args:
        return render_template(
            "admin_work_error.html", message="Åtgärden är inte längre tillgänglig."
        ), 410
    return _render_reminders()


@workspace.post("/admin/paminnelser/installningar")
def reminders_settings():
    _require_post()
    try:
        months = parse_reminder_months(request.form.get("reminder_months", "").strip())
    except ReminderConfigurationError as exc:
        return _render_reminders(error=str(exc), status_code=400)

    period = "1 månad" if months == 1 else f"{months} månader"
    try:
        with get_engine().begin() as conn:
            save_reminder_months(conn, months)
            log_admin_action(
                actor_name(), "ändrade framförhållningen för utgångspåminnelser",
                f"Framförhållningen är nu {period}.", conn=conn, object_type="utgångspåminnelse",
            )
    except SQLAlchemyError as exc:
        logger.warning("Framförhållningen kunde inte sparas (%s).", type(exc).__name__)
        return _render_reminders(error="Det gick inte att spara framförhållningen.", status_code=500)

    flash(f"Framförhållningen har sparats som {period}.", "success")
    return redirect(url_for("admin_work.reminders"))


@workspace.post("/admin/paminnelser/kor")
def reminders_run():
    _require_post()
    if "certificate_id" in request.args:
        return render_template(
            "admin_work_error.html", message="Åtgärden är inte längre tillgänglig."
        ), 410
    try:
        result = run_expiry_reminder_job(
            expected_confirmation=request.form.get("confirmation", ""),
            confirmation_key=_reminder_confirmation_key(),
            actor_id=actor_id(),
        )
    except ReminderSelectionChanged as exc:
        return _render_reminders(error=str(exc), status_code=409)
    except Exception as exc:
        logger.warning("Manuell påminnelsekörning avbröts (%s).", type(exc).__name__)
        return _render_reminders(
            error="Körningen kunde inte slutföras. Se körningshistoriken för registrerat utfall.",
            status_code=500,
        )
    try:
        log_admin_action(
            actor_name(),
            "körde utgångspåminnelser",
            "Administratören bekräftade påminnelseurvalet.",
            object_type="utgångspåminnelse",
            result="delvis_sparad" if result.partial else "sparad",
        )
    except SQLAlchemyError as exc:
        logger.warning("Manuell påminnelsekörning kunde inte loggas (%s).", type(exc).__name__)
        return _render_reminders(
            result=result,
            error="Körningen registrerades i körningshistoriken. Den extra loggposten saknas.",
        )
    return _render_reminders(result=result)


# Copyright (c) Liam Suorsa and Mika Suorsa
