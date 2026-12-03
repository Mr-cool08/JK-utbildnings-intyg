from __future__ import annotations

import logging
import time
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue

from functions import security
from functions.admin import AdminActor
from functions.admin_accounts import get_active_admin
from functions.pdf import service as pdf


logger = logging.getLogger(__name__)
blueprint = Blueprint("admin", __name__)

_PUBLIC_ADMIN_ENDPOINTS = {
    "admin.login_admin",
    "admin.admin_recover_account",
    "admin.admin_open_recovery_link",
    "admin.admin_reset_password",
}
_ADMIN_SESSION_KEYS = (
    "admin_logged_in",
    "admin_username",
    "admin_id",
    "admin_session_version",
    "admin_login_time",
)

_NAVIGATION = (
    (
        "Adminpanelen",
        (
            ("admin.admin", "Översikt"),
            ("admin.admin_administrators", "Administratörer"),
        ),
    ),
    (
        "Arbetsytor",
        (
            ("admin.admin_applications", "Ansökningar"),
            ("admin.admin_accounts", "Standardkonton"),
            ("admin.admin_certificates", "Intyg"),
            ("admin.admin_company_accounts", "Företag"),
            ("admin.admin_link_requests", "Kopplingsförfrågningar"),
            ("admin.admin_invoicing", "Fakturering"),
            ("admin.admin_categories", "Kategorier"),
        ),
    ),
    (
        "Uppföljning",
        (
            ("admin.admin_mail", "E-post och aktivering"),
            ("admin.admin_reminders", "Påminnelser"),
            ("admin.admin_integrations", "Integrationer"),
            ("admin.admin_data_quality", "Datakvalitet"),
            ("admin.admin_system_status", "Systemstatus"),
            ("admin.admin_settings", "Inställningar"),
            ("admin.admin_advanced", "Avancerat"),
            ("admin.admin_audit", "Revisionshistorik"),
            ("admin.admin_guide", "Guide"),
        ),
    ),
)

_NAVIGATION_PARENTS = {
    "admin.admin_create_administrator": "admin.admin_administrators",
    "admin.admin_administrator_detail": "admin.admin_administrators",
    "admin.admin_create_account": "admin.admin_accounts",
    "admin.admin_account_detail": "admin.admin_accounts",
    "admin.admin_application_detail": "admin.admin_applications",
    "admin.admin_certificate_detail": "admin.admin_certificates",
    "admin.admin_change_certificate": "admin.admin_certificates",
    "admin.admin_company_detail": "admin.admin_company_accounts",
    "admin.admin_create_company": "admin.admin_company_accounts",
    "admin.admin_legacy_company_accounts": "admin.admin_company_accounts",
}


@blueprint.context_processor
def _admin_template_context() -> dict[str, Any]:
    return {
        "admin_csrf_token": security.ensure_csrf_token,
        "admin_actor": g.get("admin_actor"),
        "admin_public_endpoint": request.endpoint in _PUBLIC_ADMIN_ENDPOINTS,
        "admin_has_route": lambda endpoint: endpoint in current_app.view_functions,
        "admin_navigation_parent": _NAVIGATION_PARENTS.get(request.endpoint or ""),
        "admin_navigation": [
            (
                group,
                [
                    (endpoint, label)
                    for endpoint, label in links
                    if endpoint in current_app.view_functions
                ],
            )
            for group, links in _NAVIGATION
        ],
    }


@blueprint.before_request
def _protect_admin_request() -> ResponseReturnValue | None:
    is_login = request.endpoint == "admin.login_admin"
    is_api = request.path.startswith(("/admin/api/", "/admin/advanced/api/"))
    is_public = request.endpoint in _PUBLIC_ADMIN_ENDPOINTS
    g.admin_actor = _resolve_admin_session()
    if not is_public and g.admin_actor is None:
        if is_api:
            abort(403)
        if request.path == "/admin" and request.method == "POST":
            abort(401)
        return redirect(url_for("admin.login_admin"))

    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return None
    if security.validate_csrf_token(allow_query=False):
        if request.is_json and not isinstance(request.get_json(silent=True), dict):
            return jsonify({"status": "error", "message": "Ogiltig begäran."}), 400
        return None
    if is_login:
        return render_template("admin_login.html", error=CSRF_EXPIRED_MESSAGE), 400
    if is_public:
        return render_template("admin_csrf_error.html", error=CSRF_EXPIRED_MESSAGE), 400
    if request.endpoint == "admin.logout_admin":
        return render_template("admin_logout.html", error=CSRF_EXPIRED_MESSAGE), 400
    status = (
        403
        if request.endpoint
        in {
            "admin.admin_remove_supervisor_connection",
            "admin.admin_change_supervisor_connection",
            "admin.admin_delete_supervisor_account_route",
        }
        else 400
    )
    return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), status


def _resolve_admin_session() -> AdminActor | None:
    account_id = session.get("admin_id")
    version = session.get("admin_session_version")
    issued = session.get("admin_login_time")
    if (
        type(account_id) is int
        and account_id > 0
        and isinstance(version, str)
        and type(issued) is int
        and 0 <= time.time() - issued <= 12 * 60 * 60
    ):
        actor = get_active_admin(account_id, version)
        if actor is not None:
            return actor
    for key in _ADMIN_SESSION_KEYS:
        session.pop(key, None)
    return None


@blueprint.after_request
def _protect_admin_response(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; object-src 'none'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'self'"
    )
    return response


def _api_error_response(
    user_message: str,
    status_code: int,
    *,
    severity: str = "warning",
    error: Exception | None = None,
    extra: dict[str, Any] | None = None,
) -> tuple[Response, int]:
    # Undvik databasparametrar och personuppgifter från undantag eller anrop.
    logger.log(
        logging.WARNING if severity == "warning" else logging.ERROR,
        "Admin-API %s: %s (%s)",
        request.endpoint,
        status_code,
        type(error).__name__ if error is not None else "-",
    )
    return jsonify({"status": "error", "message": user_message}), status_code


def _safe_user_error(message: str, allowed: set[str], fallback: str) -> str:
    # Returnera bara godkända felmeddelanden till användaren.
    cleaned = (message or "").strip()
    return next((approved for approved in allowed if approved == cleaned), fallback)


ALLOWED_PDF_UPLOAD_ERRORS = {
    pdf.NO_UPLOAD_FILE_ERROR,
    pdf.INVALID_UPLOAD_FILENAME_ERROR,
    pdf.UNSUPPORTED_UPLOAD_FORMAT_ERROR,
    "Filen verkar inte vara en giltig PDF.",
    "Exakt en kurskategori måste väljas.",
    "Bilden kunde inte konverteras till PDF.",
    "PDF:en blockerades av säkerhetsskannern.",
}


CSRF_EXPIRED_MESSAGE = "Formuläret är inte längre giltigt. Ladda om sidan och försök igen."


def _require_admin() -> str:
    return require_admin_actor().display_name


def require_admin_actor() -> AdminActor:
    actor = g.get("admin_actor")
    if not isinstance(actor, AdminActor):
        abort(403)
    return actor


# Copyright (c) Liam Suorsa and Mika Suorsa
