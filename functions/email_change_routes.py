from __future__ import annotations

from flask import Blueprint, Response, current_app, render_template, request

from functions.security import ensure_csrf_token, validate_csrf_token
from services import account_email_changes as changes


email_changes = Blueprint("email_changes", __name__, url_prefix="/kontouppgifter/epostbyte")


@email_changes.after_request
def protect_response(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; form-action 'self'"
    return response


def _result_message(completed: bool) -> str:
    if completed:
        return "E-postadressen har ändrats."
    return "Din bekräftelse har sparats. Bytet slutförs när båda stegen har bekräftats."


@email_changes.route("/<token>", methods=["GET", "POST"])
def confirm_link(token: str) -> tuple[str, int]:
    context: dict[str, str] = {}
    status = 200
    try:
        if request.method == "POST":
            if not validate_csrf_token():
                raise changes.EmailChangeError("Formuläret har gått ut. Öppna länken igen.", status=400)
            context["message"] = _result_message(changes.confirm_link(token))
        else:
            address, owner = changes.link_request(token)
            context["address"] = address
            context["action"] = "Godkänn e-postbytet" if owner else "Bekräfta den nya adressen"
    except changes.EmailChangeError as exc:
        context["error"] = str(exc)
        status = exc.status
    return render_template("account_email_change.html", csrf_token=ensure_csrf_token(), **context), status


def _identity(extension: str) -> changes.Owner | None:
    resolver = current_app.extensions.get(extension)
    return resolver() if resolver else None


@email_changes.route("", methods=["GET", "POST"])
def owner_requests() -> tuple[str, int]:
    private = _identity("private_session_identity")
    company = _identity("company_session_identity")
    context: dict[str, str] = {}
    status = 200
    if private is None and company is None:
        return render_template("account_email_change.html", login_required=True), 403
    if request.method == "POST":
        try:
            request_id = request.form.get("request_id", type=int)
            if not validate_csrf_token() or not request_id or not 0 < request_id <= 2_147_483_647:
                raise changes.EmailChangeError("Formuläret har gått ut. Ladda om sidan.", status=400)
            result = changes.confirm_owner(
                request_id, request.form.get("password", ""), private=private, company=company,
            )
            if result is None:
                raise changes.EmailChangeError("Lösenordet kunde inte bekräftas.", status=400)
            context["message"] = _result_message(result)
        except changes.EmailChangeError as exc:
            context["error"] = str(exc)
            status = exc.status
    return render_template(
        "account_email_change.html", owner_requests=changes.owner_requests(private, company),
        csrf_token=ensure_csrf_token(), **context,
    ), status


# Copyright (c) Liam Suorsa and Mika Suorsa
