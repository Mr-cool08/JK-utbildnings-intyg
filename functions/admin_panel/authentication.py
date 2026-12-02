from __future__ import annotations

import logging
import time

from flask import redirect, render_template, request, session, url_for

from functions.admin import log_admin_action
from functions.admin_authentication import AdminBootstrapUnavailable, authenticate_admin_account
from functions.requests import clear_public_submission, register_public_submission
from functions.security import ensure_csrf_token

from .http import blueprint, require_admin_actor


logger = logging.getLogger(__name__)


@blueprint.route("/login_admin", methods=["POST", "GET"])
def login_admin():
    if request.method != "POST":
        return render_template("admin_login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip_key = f"admin:{request.remote_addr or 'okänd'}"
    if not register_public_submission(ip_key):
        return render_template(
            "admin_login.html", error="För många inloggningsförsök. Försök igen senare."
        ), 429
    try:
        actor = authenticate_admin_account(username, password)
    except AdminBootstrapUnavailable:
        logger.critical(
            "Administratörsinloggningen saknar konfiguration för den första inloggningen."
        )
        return render_template(
            "admin_login.html", error="Administratörsinloggningen är inte tillgänglig."
        ), 503
    if actor is None:
        logger.warning("Ogiltigt administratörsinloggningsförsök")
        return render_template(
            "admin_login.html", error="Användarnamnet eller lösenordet är fel."
        ), 401

    log_admin_action(
        actor.display_name,
        "loggade in som administratör",
        f"administratorskonto={actor.id}",
        actor=actor,
    )
    session.clear()
    session.permanent = True
    session["admin_logged_in"] = True
    session["admin_username"] = actor.username
    session["admin_id"] = actor.id
    session["admin_session_version"] = actor.session_version
    session["admin_login_time"] = int(time.time())
    ensure_csrf_token()
    clear_public_submission(ip_key)
    return redirect(url_for("admin.admin"))


@blueprint.route("/admin/logga-ut", methods=["GET", "POST"])
def logout_admin():
    if request.method != "POST":
        return render_template("admin_logout.html")
    actor = require_admin_actor()
    try:
        log_admin_action(
            actor.display_name,
            "loggade ut som administratör",
            f"administratorskonto={actor.id}",
            actor=actor,
        )
    finally:
        session.clear()
    return redirect(url_for("admin.login_admin"), code=303)


# Copyright (c) Liam Suorsa and Mika Suorsa
