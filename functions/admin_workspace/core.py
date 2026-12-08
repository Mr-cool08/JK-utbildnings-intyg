from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
from hmac import compare_digest
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import (
    Blueprint, Response, abort, current_app, g, jsonify, redirect, render_template,
    request, session, url_for,
)
from flask.typing import ResponseReturnValue

from functions.security import CSRF_SESSION_KEY, ensure_csrf_token as csrf_token

from .identity import AdminIdentity, session_identity


workspace = Blueprint("admin_work", __name__)
ADMIN_SESSION_SECONDS = 8 * 60 * 60
_SESSION_FIELDS = (
    "admin_id", "admin_version", "admin_expires_at", "admin_logged_in", "admin_username",
)
_PUBLIC = {"login_admin", "admin_work.recover", "admin_work.reset"}
_TABLE_WRITES = {"admin_advanced_create", "admin_advanced_update", "admin_advanced_delete"}
_REPLACEMENT_VIEWS = (
    (partial(url_for, "admin_work.certificate_upload", _external=False), ("admin",)),
    (partial(url_for, "admin_work.applications_list", _external=False), (
        "admin_applications", "admin_approve_application", "admin_reject_application",
    )),
    (partial(url_for, "admin_work.certificates", _external=False), (
        "admin_delete_pdf", "admin_update_pdf",
    )),
    (partial(url_for, "admin_work.people_list", _external=False), (
        "admin_delete_account", "admin_update_account", "admin_send_create_password_link",
    )),
    (partial(url_for, "admin_work.mail_history", _external=False), ("admin_send_password_reset",)),
    (partial(url_for, "admin_work.companies_list", _external=False), (
        "admin_create_supervisor_route", "admin_link_supervisor_route",
        "admin_remove_supervisor_connection", "admin_change_supervisor_connection",
        "admin_delete_supervisor_account_route",
    )),
)
_RETIRED_ADMIN_WRITES = {
    endpoint: build_url for build_url, endpoints in _REPLACEMENT_VIEWS for endpoint in endpoints
}


def start_session(identity: AdminIdentity) -> None:
    clear_admin_session()
    session.update(
        admin_id=identity.id,
        admin_version=identity.version,
        admin_expires_at=int(datetime.now(timezone.utc).timestamp()) + ADMIN_SESSION_SECONDS,
        admin_logged_in=True,
        admin_username=identity.display_name,
    )


def clear_admin_session() -> None:
    for key in _SESSION_FIELDS:
        session.pop(key, None)


def current_admin() -> AdminIdentity:
    actor = g.get("admin_actor")
    if not isinstance(actor, AdminIdentity):
        abort(403)
    return actor


def actor_id() -> int:
    return current_admin().id


def actor_name() -> str:
    return current_admin().display_name


def is_admin_path() -> bool:
    return (
        request.blueprint == workspace.name
        or request.path == "/admin" or request.path.startswith("/admin/")
        or request.path == "/login_admin" or request.path.startswith("/verify_certificate/")
    )


def _session_actor() -> AdminIdentity | None:
    admin_id = session.get("admin_id")
    version = session.get("admin_version")
    expires = session.get("admin_expires_at")
    if (
        type(admin_id) is int and type(version) is int and type(expires) is int
        and datetime.now(timezone.utc).timestamp() < expires
    ):
        identity = session_identity(admin_id, version)
        if identity:
            session.setdefault("admin_logged_in", True)
            session.setdefault("admin_username", identity.display_name)
            return identity
    clear_admin_session()
    return None


def _csrf_valid() -> bool:
    expected = session.get(CSRF_SESSION_KEY)
    if not isinstance(expected, str):
        return False
    candidate = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if candidate is None and request.is_json:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            candidate = data.get("csrf_token")
    return isinstance(candidate, str) and compare_digest(candidate.encode(), expected.encode())


def protect_admin() -> ResponseReturnValue | None:
    if not is_admin_path():
        return None
    g.admin_actor = _session_actor()
    api = request.path.startswith(("/admin/api/", "/admin/advanced/api/"))
    if request.endpoint not in _PUBLIC and g.admin_actor is None:
        if api:
            abort(403)
        if request.path == "/admin" and request.method == "POST":
            abort(401)
        return redirect(url_for("login_admin"))
    if request.method not in {"GET", "HEAD", "OPTIONS"} and not _csrf_valid():
        error = "Formuläret är inte längre giltigt. Ladda om sidan och försök igen."
        if api or request.path == "/admin":
            legacy_forbidden = request.endpoint in {
                "admin_remove_supervisor_connection", "admin_change_supervisor_connection",
                "admin_delete_supervisor_account_route",
            }
            return jsonify(status="error", message="Ogiltig CSRF-token."), 403 if legacy_forbidden else 400
        return render_template("admin_work_error.html", message=error), 400
    if request.is_json and request.method not in {"GET", "HEAD", "OPTIONS"}:
        if not isinstance(request.get_json(silent=True), dict):
            return jsonify(status="error", message="Ogiltig begäran."), 400
    replacement = _RETIRED_ADMIN_WRITES.get(request.endpoint or "")
    if request.method == "POST" and replacement:
        message = "Åtgärden har flyttats. Öppna den aktuella arbetsvyn."
        destination = replacement()
        if api:
            return jsonify(status="error", message=message, destination=destination), 410
        return render_template(
            "admin_work_error.html", message=message, destination=destination,
        ), 410
    if request.endpoint in _TABLE_WRITES:
        return jsonify(status="error", message="Ändra uppgifter i den berörda arbetsvyn."), 405
    return None


def admin_response(response: Response) -> Response:
    if is_admin_path():
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response


def admin_timezone() -> ZoneInfo | timezone:
    try:
        return ZoneInfo(current_app.config.get("APP_TIMEZONE", "Europe/Stockholm"))
    except ZoneInfoNotFoundError:
        return timezone.utc


def local_admin_time(value: datetime | None) -> str:
    if value is None:
        return "Uppgift saknas"
    timestamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(admin_timezone()).strftime("%Y-%m-%d %H:%M %Z")


def admin_context() -> dict[str, Any]:
    path = request.path
    section = request.endpoint
    for prefix, root in (
        ("/admin/ansokningar", "admin_applications"),
        ("/admin/konton", "admin_accounts"),
        ("/admin/foretag", "admin_company_accounts"),
        ("/admin/intyg", "admin_certificates"),
        ("/admin/fakturering", "admin_invoicing"),
        ("/admin/administratorer", "admin_work.administrators"),
        ("/admin/utskick", "admin_work.mail_history"),
        ("/admin/paminnelser", "admin_work.reminders"),
        ("/admin/integrationer", "admin_advanced"),
    ):
        if path.startswith(prefix):
            section = root
            break
    search_return = request.args.get("sokretur", "")
    return {
        "admin_identity": g.get("admin_actor") if is_admin_path() else None,
        "admin_csrf_token": csrf_token,
        "admin_local_time": local_admin_time,
        "admin_has_endpoint": lambda endpoint: endpoint in current_app.view_functions,
        "admin_section": section,
        "admin_search_return": search_return if len(search_return) <= 1024 else "",
    }


# Copyright (c) Liam Suorsa and Mika Suorsa
