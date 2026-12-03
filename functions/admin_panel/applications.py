from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import date, datetime, time, timezone
from typing import Any, Callable

from flask import current_app, flash, jsonify, redirect, render_template, request, session, url_for

import functions
from functions.admin_mail import MAIL_ERRORS, MAIL_STATES, send_tracked_admin_mail
from functions.applications import (
    ApplicationConflict,
    ApplicationNotFound,
    application_has_valid_identity,
    application_revision,
    get_application_activation_request,
    get_latest_application_mail_attempt,
    search_application_requests,
    update_pending_application,
)
from functions.emails import service as email_service
from functions.logging import _resolve_timezone

from .http import _require_admin, _safe_user_error, blueprint
from .list_context import list_reference, remember_list, restore_list

logger = logging.getLogger(__name__)

STATUS_LABELS = {"pending": "Väntar på granskning", "approved": "Godkänd", "rejected": "Avslagen"}
ACCOUNT_TYPE_LABELS = {"standard": "Standardkonto", "foretagskonto": "Företagskonto"}
_LIST_FILTERS = ("status", "account_type", "search", "from_date", "through_date", "sort", "page")
_EDIT_FIELDS = (
    "name", "email", "personnummer", "orgnr_normalized", "company_name",
    "invoice_address", "invoice_contact", "invoice_reference", "comment",
)
_APPLICATION_RESPONSE_FIELDS = (
    "id", "account_type", "name", "email", "orgnr_normalized", "company_name",
    "invoice_address", "invoice_contact", "invoice_reference", "comment", "status",
    "reviewed_by", "decision_reason", "created_at", "updated_at", "reviewed_at",
)
_DECISION_RESPONSE_FIELDS = (
    "id", "company_id", "user_id", "orgnr", "email", "supervisor_email", "account_type",
    "name", "company_name", "company_created", "invoice_address", "invoice_contact",
    "invoice_reference", "user_activation_required", "pending_supervisor_created",
    "supervisor_activation_required", "decision_reason",
)


def _send_application_email(
    application_id: int,
    message: str,
    kind: str,
    send: Callable[[], None],
) -> dict[str, str]:
    delivery = {"message": message, "email_type": kind}
    mail_kind = {"activation": "ansokningsaktivering", "password_reset": "ansokningsatkomst", "rejection": "ansokningsavslag"}
    status = send_tracked_admin_mail(mail_kind[kind], f"ansokan:{application_id}", send)
    if status == "accepterat_av_smtp":
        delivery.update(email_status="accepted", message=f"{message} E-postservern tog emot meddelandet.")
    elif status == "avstangt":
        delivery.update(email_status="disabled", email_warning="E-postutskick är avstängda.")
    else:
        delivery.update(email_status="failed", email_warning="E-postmeddelandet kunde inte skickas.")
    return delivery


def _send_activation(result: dict[str, Any]) -> None:
    recipient = result["email"]
    if result["account_type"] == "standard":
        link = url_for("create_user", pnr_hash=result["user_personnummer_hash"], _external=True)
    else:
        token = functions.ensure_pending_supervisor_activation_token(recipient)
        link = url_for("supervisor_create", activation_token=token, _external=True)
    email_service.send_creation_email(recipient, link)


def _send_supervisor_access(result: dict[str, Any], admin: str) -> None:
    recipient = result["supervisor_email"] or result["email"]
    token = functions.create_supervisor_password_reset_token(
        recipient, admin=admin, membership_id=result["user_id"]
    )
    link = url_for("supervisor_password_reset", token=token, _external=True)
    email_service.send_password_reset_email(recipient, link)


def _application_decision(
    application_id: int,
    decision: str,
    admin: str,
    reason: str | None,
    revision: str | None = None,
) -> dict[str, Any]:
    if decision == "approved":
        result = functions.approve_application_request(application_id, admin, reason, revision=revision)
        if result.get("user_activation_required") or result.get("supervisor_activation_required"):
            delivery = _send_application_email(
                application_id, "Ansökan godkänd.", "activation", lambda: _send_activation(result)
            )
        elif result["account_type"] == "foretagskonto":
            delivery = _send_application_email(
                application_id, "Ansökan godkänd.", "password_reset", lambda: _send_supervisor_access(result, admin)
            )
        else:
            delivery = {"message": "Ansökan godkänd.", "email_status": "not_required"}
    elif decision == "rejected":
        result = functions.reject_application_request(application_id, admin, reason, revision=revision)
        delivery = _send_application_email(
            application_id, "Ansökan avslogs.", "rejection",
            lambda: email_service.send_application_rejection_email(
                result["email"], result["company_name"], result["decision_reason"]
            ),
        )
    else:
        raise ValueError("Ange ett giltigt ansökningsbeslut.")
    public_result = {key: result[key] for key in _DECISION_RESPONSE_FIELDS if key in result}
    return {"status": "success", "data": public_result, **delivery}


def _error_details(exc: Exception, application_id: int) -> tuple[str, int]:
    if isinstance(exc, ApplicationNotFound):
        return "Ansökan hittades inte.", 404
    if isinstance(exc, ApplicationConflict):
        return _safe_user_error(
            str(exc), _CONFLICT_MESSAGES, "Ansökan kan inte behandlas i sitt nuvarande läge.",
        ), 409
    if isinstance(exc, ValueError):
        return _safe_user_error(
            str(exc), _VALIDATION_MESSAGES, "Kontrollera ansökans uppgifter och försök igen.",
        ), 400
    logger.error("Kunde inte behandla ansökan %s (%s).", application_id, type(exc).__name__)
    return "Ansökan kunde inte behandlas. Försök igen.", 500


_CONFLICT_MESSAGES = {
    "Aktiveringsmejl kan skickas när ansökan är godkänd.",
    "Ansökan har ändrats. Ladda om uppgifterna och granska den igen.",
    "Ansökan saknar en giltig personnummerreferens.",
    "Ansökan är redan hanterad.",
    "Företagskontot för ansökan hittades inte.",
    "Företagskontot väntar inte på aktivering.",
    "Standardkontot väntar inte på aktivering.",
}
_LIST_VALIDATION_MESSAGES = {
    "Ange en giltig ansökningsstatus.",
    "Ange en giltig kontotyp.",
    "Ange en giltig sida och antal poster.",
    "Ange en giltig sortering.",
    "Ange ett giltigt sidnummer.",
    "Ange giltiga datum för sökningen.",
    "Från-datum får inte ligga efter till-datum.",
    "Sökningen får innehålla högst 200 tecken.",
}
_VALIDATION_MESSAGES = {
    "Ange den sökandes namn.",
    "Ange en giltig e-postadress.",
    "Ogiltig e-postadress.",
    "Ange ett giltigt ansökningsbeslut.",
    "Ange ett svenskt personnummer.",
    "Ange ett giltigt organisationsnummer.",
    "Ange en fakturaadress.",
    "Ange en fakturakontakt.",
    "Ange en fakturamärkning.",
    "Ange en motivering för avslaget.",
    "Ange företagets namn.",
    "Ansökan saknar personnummer och kan inte godkännas.",
    "Det finns redan ett företagskonto för detta organisationsnummer.",
    "Det finns redan ett standardkonto för uppgifterna.",
    "Det finns redan ett standardkonto med detta personnummer.",
    "E-postadressen används redan för ett annat standardkonto eller personnumret är kopplat till en annan e-postadress.",
    "E-postadressen är redan registrerad.",
    "Ett eller flera av fälten kan inte ändras.",
    "Företagsnamn saknas för detta organisationsnummer.",
    "Kontot kunde inte registreras. Kontrollera om uppgifterna redan används.",
    "Kontrollera ansökans textfält och försök igen.",
    "Motiveringen får innehålla högst 1000 tecken.",
    "Organisationsnummer saknas för företagskontot.",
    "Personnummer och e-post måste tillhöra samma standardkonto.",
    "Bekräfta att du har granskat uppgifterna innan du fattar beslutet.",
    "Uppgifterna används redan i en annan väntande ansökan.",
}


def _json_decision(application_id: int, decision: str, reason: str | None, revision: str | None = None):
    admin = _require_admin()
    try:
        result = _application_decision(application_id, decision, admin, reason, revision)
    except Exception as exc:
        message, code = _error_details(exc, application_id)
        return jsonify({"status": "error", "message": message}), code
    return jsonify(result)


def _boundary(value: str, clock: time) -> datetime | None:
    if not value:
        return None
    try:
        selected = date.fromisoformat(value)
        tz = _resolve_timezone(current_app.config.get("APP_TIMEZONE", "Europe/Stockholm"))
        return datetime.combine(selected, clock, tzinfo=tz).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Ange giltiga datum för sökningen.") from None


def _date_label(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    tz = _resolve_timezone(current_app.config.get("APP_TIMEZONE", "Europe/Stockholm"))
    return value.astimezone(tz).strftime("%Y-%m-%d %H:%M")


def _application_list():
    saved = restore_list("ansokningar") if request.method == "GET" else None
    source: Mapping[str, str]
    if saved is not None:
        source = saved
    else:
        source = request.form if request.method == "POST" else request.args
    filters = {name: source.get(name, "") for name in _LIST_FILTERS}
    # Fritext skickas från formuläret eftersom den kan innehålla kontaktuppgifter.
    if request.method == "GET" and saved is None:
        filters["search"] = ""
    filters["sort"] = filters["sort"] or "newest"
    error, code = None, 200
    page, rows, has_next = 1, [], False
    try:
        try:
            page = int(filters["page"] or "1")
        except ValueError:
            raise ValueError("Ange ett giltigt sidnummer.") from None
        rows, has_next = search_application_requests(
            status=filters["status"],
            account_type=filters["account_type"],
            search=filters["search"],
            from_time=_boundary(filters["from_date"], time.min),
            through_time=_boundary(filters["through_date"], time.max),
            sort=filters["sort"],
            page=page,
        )
    except ValueError as exc:
        error = _safe_user_error(
            str(exc), _LIST_VALIDATION_MESSAGES, "Kontrollera sökfiltren och försök igen.",
        )
        code = 400
    for row in rows:
        row["created_label"] = _date_label(row["created_at"])
    list_ref = list_reference("ansokningar") if saved is not None else ""
    has_filters = any(
        filters[name] for name in _LIST_FILTERS if name not in {"sort", "page"}
    )
    if not list_ref and rows and (has_filters or filters["sort"] != "newest" or page > 1):
        list_ref = remember_list("ansokningar", {**filters, "page": str(page)})
    return render_template(
        "admin_applications.html", applications=rows, filters=filters, page=page, has_next=has_next,
        error=error, status_labels=STATUS_LABELS, account_type_labels=ACCOUNT_TYPE_LABELS,
        list_ref=list_ref,
    ), code


@blueprint.route("/admin/ansokningar", methods=["GET", "POST"])
def admin_applications():
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin.login_admin"))
    if request.method == "POST":
        application_id = request.form.get("application_id", type=int)
        if application_id is None:
            return jsonify({"status": "error", "message": "Ange ett giltigt ansöknings-ID."}), 400
        return _json_decision(
            application_id, request.form.get("application_status", ""), request.form.get("reason")
        )
    return _application_list()


@blueprint.post("/admin/ansokningar/sok")
def admin_search_applications():
    _require_admin()
    return _application_list()


def _serialize_application_row(row: dict[str, Any]) -> dict[str, Any]:
    result = {key: row.get(key) for key in _APPLICATION_RESPONSE_FIELDS}
    for key in ("created_at", "updated_at", "reviewed_at"):
        value = result.get(key)
        result[key] = value.isoformat() if isinstance(value, datetime) else None
    if "personnummer_hash" in row:
        result["has_personnummer"] = application_has_valid_identity(row)
        result["revision"] = application_revision(row)
    return result


@blueprint.get("/admin/api/ansokningar")
def admin_list_applications():
    _require_admin()
    try:
        rows = functions.list_application_requests(request.args.get("status"))
    except ValueError:
        return jsonify({"status": "error", "message": "Ange en giltig ansökningsstatus."}), 400
    return jsonify({"status": "success", "data": [_serialize_application_row(row) for row in rows]})


@blueprint.get("/admin/api/ansokningar/<int:application_id>")
def admin_get_application(application_id: int):
    _require_admin()
    row = functions.get_application_request(application_id)
    if not row:
        return jsonify({"status": "error", "message": "Ansökan hittades inte."}), 404
    return jsonify({"status": "success", "data": _serialize_application_row(row)})


def _decision_payload() -> dict[str, Any]:
    if not request.is_json:
        return dict(request.form)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Ange ett giltigt beslutsunderlag.")
    return payload


@blueprint.post("/admin/api/ansokningar/<int:application_id>/godkann")
@blueprint.post("/admin/api/ansokningar/<int:application_id>/avslag", endpoint="admin_reject_application")
def admin_approve_application(application_id: int):
    _require_admin()
    try:
        payload = _decision_payload()
    except ValueError:
        return jsonify({"status": "error", "message": "Ange ett giltigt beslutsunderlag."}), 400
    decision = "rejected" if request.endpoint == "admin.admin_reject_application" else "approved"
    return _json_decision(application_id, decision, payload.get("reason"), payload.get("revision"))


@blueprint.route("/admin/ansokningar/<int:application_id>", methods=["GET", "POST"])
def admin_application_detail(application_id: int):
    if not session.get("admin_logged_in"):
        return redirect(url_for("admin.login_admin"))
    list_ref = list_reference("ansokningar") or None
    error, code = None, 200
    action = ""
    if request.method == "POST":
        admin = _require_admin()
        action = request.form.get("action")
        try:
            if action == "edit":
                edited = update_pending_application(
                    application_id, admin,
                    {field: request.form[field] for field in _EDIT_FIELDS if field in request.form},
                    revision=request.form.get("revision", ""),
                )
                result = {"message": "Ansökan uppdaterades." if edited else "Inga ändringar behövde sparas."}
            elif action == "resend":
                activation = get_application_activation_request(application_id)
                functions.log_admin_action(admin, "begärde nytt aktiveringsmejl", f"application_id={application_id}")
                result = _send_application_email(
                    application_id, "Omsändningen behandlades.", "activation",
                    lambda: _send_activation(activation),
                )
            else:
                reason = request.form.get("reason", "")
                if request.form.get("confirm") != "yes":
                    raise ValueError("Bekräfta att du har granskat uppgifterna innan du fattar beslutet.")
                if action == "rejected" and not reason.strip():
                    raise ValueError("Ange en motivering för avslaget.")
                result = _application_decision(
                    application_id, request.form.get("action", ""), admin,
                    reason, request.form.get("revision", ""),
                )
        except Exception as exc:
            error, code = _error_details(exc, application_id)
        else:
            flash(result["message"], "success")
            if result.get("email_warning"):
                flash(result["email_warning"], "error")
            return redirect(url_for(
                "admin.admin_application_detail", application_id=application_id, lista=list_ref,
            ), code=303)

    row = functions.get_application_request(application_id)
    if row is None:
        return render_template("error.html", code=404, message="Ansökan hittades inte."), 404
    data = _serialize_application_row(row)
    for field in ("created", "updated", "reviewed"):
        data[f"{field}_label"] = _date_label(row[f"{field}_at"])
    can_resend = False
    if row["status"] == "approved":
        try:
            get_application_activation_request(application_id)
        except ValueError:
            pass
        else:
            can_resend = True
    form_values = {}
    if error and action == "edit" and code != 409:
        form_values = {
            field: request.form[field][:2000] for field in _EDIT_FIELDS
            if field in request.form and field != "personnummer"
        }
    email_delivery = None
    if row["status"] in {"approved", "rejected"}:
        attempt = get_latest_application_mail_attempt(application_id)
        if attempt is not None:
            email_delivery = {
                "status": MAIL_STATES.get(attempt["state"], "Okänd"),
                "error": MAIL_ERRORS.get(attempt["error_code"]),
                "time": _date_label(attempt["finished_at"] or attempt["created_at"]),
            }
    return render_template(
        "admin_application_detail.html", application=data, error=error,
        status_labels=STATUS_LABELS, account_type_labels=ACCOUNT_TYPE_LABELS,
        can_resend=can_resend, form_values=form_values, submitted_action=action,
        submitted_reason=request.form.get("reason", "")[:1000],
        email_delivery=email_delivery, list_ref=list_ref,
    ), code


# Copyright (c) Liam Suorsa and Mika Suorsa
