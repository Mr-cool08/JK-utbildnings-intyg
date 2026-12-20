from __future__ import annotations

from flask import (
    Blueprint, Response, current_app, flash, g, redirect, render_template,
    request, session, url_for,
)
from flask.typing import ResponseReturnValue

import functions
from functions.security import ensure_csrf_token, validate_csrf_token
from functions.security.company_links import (
    company_link_selection_proof, company_link_selection_verifier,
)
from scripts.send_expiry_reminders import ReminderConfigurationError, get_reminder_months
from services import account_reminders as reminders
from services import account_security as security


account_settings = Blueprint("account_settings", __name__)
_PORTAL_ENDPOINTS = {
    "private": ("login", "dashboard", ".private"),
    "company": ("supervisor_login", "supervisor_dashboard", ".company"),
}
_SECURITY_ACTIONS = {
    "change_email", "cancel_email", "resend_email", "change_password", "logout_all",
}
_RECIPIENT_ACTIONS = {"pause", "resume", "remove", "resend", "test"}
_FORM_EXPIRED = "Formuläret har gått ut. Ladda om sidan och försök igen."


@account_settings.after_request
def protect_response(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; form-action 'self'"
    return response


def _form_id(key: str) -> int:
    value = request.form.get(key, type=int)
    if not value or not 1 <= value <= 2_147_483_647:
        raise reminders.ReminderError(_FORM_EXPIRED)
    return value


def _disconnect(identity: str) -> str:
    connection_id = _form_id("connection_id")
    verify = company_link_selection_verifier(identity, "connection", connection_id)
    if not verify or not functions.user_remove_supervisor_connection_by_id(
        identity, connection_id, verify_selection=verify,
    ):
        raise reminders.ReminderError("Kopplingen kunde inte tas bort. Ladda om sidan.")
    return "Företagskopplingen har tagits bort. Dina intyg finns kvar."


def _perform(kind: str, owner: reminders.Owner, action: str) -> str:
    form = request.form
    if action in _SECURITY_ACTIONS:
        return security.perform(kind, owner, action, form)
    if action == "save_reminders":
        reminders.save_preferences(
            owner, company=kind == "company", period=form.get("period", ""),
            months=form.get("months", ""), enabled=form.get("enabled") == "1",
        )
        return "Påminnelseinställningarna har sparats."
    if kind == "private" and action == "disconnect":
        return _disconnect(owner[1])
    if kind == "company":
        if action == "invite":
            security.verify_company_password(owner, form.get("current_password", ""))
            return reminders.manage_recipients(owner, action, email=form.get("email", ""))
        if action in _RECIPIENT_ACTIONS:
            return reminders.manage_recipients(owner, action, recipient_id=_form_id("recipient_id"))
        if action in {"enable_primary", "disable_primary", "test_primary"}:
            return reminders.manage_recipients(owner, action)
    raise reminders.ReminderError("Ogiltigt val.")


def _settings(kind: str) -> ResponseReturnValue:
    company = kind == "company"
    login, dashboard, settings = _PORTAL_ENDPOINTS[kind]
    owner = current_app.extensions[f"{kind}_session_identity"]()
    if owner is None:
        return redirect(url_for(login))
    error = None
    action = request.form.get("action", "")
    if request.method == "POST":
        if not validate_csrf_token():
            flash(_FORM_EXPIRED, "error")
            return redirect(url_for(settings))
        try:
            message = _perform(kind, owner, action)
        except (security.SecurityError, reminders.ReminderError) as exc:
            error = str(exc)
        else:
            flash(message, "success")
            return redirect(url_for(login if action == "logout_all" else settings))
    try:
        contact = security.details(kind, owner)
        preferences = reminders.details(owner, company=company)
    except (security.SecurityError, reminders.ReminderError) as exc:
        flash(str(exc), "error")
        return redirect(url_for(dashboard))
    connections = [] if company else functions.list_user_supervisor_connections(owner[1])
    for row in connections:
        row["action_proof"] = company_link_selection_proof(
            owner[1], "connection", row["connection_id"],
            row["supervisor_email"], row["created_at"],
        )
    try:
        default_months = get_reminder_months()
    except ReminderConfigurationError:
        default_months = None
    return render_template(
        "account_settings.html", csrf_token=ensure_csrf_token(), is_company=company,
        account_name=g.supervisor_credential.name if company else session.get("username"),
        default_months=default_months, supervisor_connections=connections,
        settings_error=error, failed_action=action if error else "",
        failed_recipient=request.form.get("recipient_id", type=int),
        **contact, **preferences,
    ), 400 if error else 200


@account_settings.route("/dashboard/installningar", methods=["GET", "POST"])
def private() -> ResponseReturnValue:
    return _settings("private")


@account_settings.route("/foretagskonto/installningar", methods=["GET", "POST"])
def company() -> ResponseReturnValue:
    return _settings("company")


@account_settings.route("/kontouppgifter/paminnelser/<token>", methods=["GET", "POST"])
def confirm(token: str) -> ResponseReturnValue:
    template = "confirm_reminder_recipient.html"
    confirm_invite = request.method == "POST"
    if confirm_invite and not validate_csrf_token():
        return render_template(template, error=_FORM_EXPIRED), 400
    try:
        name = reminders.invitation(token, confirm=confirm_invite)
    except reminders.ReminderError as exc:
        return render_template(template, error=str(exc)), 410
    if confirm_invite:
        return render_template(
            template, message=f"Du får påminnelser för {name} från nästa ordinarie utskick.",
        )
    return render_template(template, company_name=name, csrf_token=ensure_csrf_token())


# Copyright (c) Liam Suorsa and Mika Suorsa
