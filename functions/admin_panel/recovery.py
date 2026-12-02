from __future__ import annotations

import logging

from flask import flash, redirect, render_template, request, session, url_for
from flask.typing import ResponseReturnValue
from sqlalchemy.exc import SQLAlchemyError

from functions.admin_password_recovery import (
    AdminRecoveryUnavailable,
    admin_recovery_claim_is_active,
    open_admin_recovery_link,
    queue_public_admin_recovery,
    redeem_admin_password_recovery,
    request_admin_password_recovery,
)
from functions.requests import register_public_submission
from functions.logging.admin_recovery import install_admin_recovery_access_filter
from functions.security import CSRF_SESSION_KEY, ensure_csrf_token

from .administrators import ADMINISTRATOR_LIST_SCOPE
from .http import blueprint, require_admin_actor
from .list_context import list_reference


logger = logging.getLogger(__name__)
install_admin_recovery_access_filter()
_CLAIM_KEY = "admin_recovery_proof"
_INVALID_LINK = "Återställningslänken är ogiltig eller har gått ut. Begär en ny länk vid behov."
_PUBLIC_CONFIRMATION = "Om uppgifterna stämmer skickas en länk till kontots e-postadress."


@blueprint.route("/login_admin/aterstallning", methods=["GET", "POST"])
def admin_recover_account() -> ResponseReturnValue:
    if request.method == "POST":
        ip_key = f"admin-recovery:{request.remote_addr or 'okänd'}"
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        if register_public_submission(ip_key) and len(username) <= 128 and len(email) <= 254:
            queue_public_admin_recovery(username, email)
        flash(_PUBLIC_CONFIRMATION, "success")
        return redirect(url_for("admin.admin_recover_account"), code=303)
    return render_template("admin_recover_account.html")


@blueprint.get("/login_admin/aterstallning/<token>")
def admin_open_recovery_link(token: str) -> ResponseReturnValue:
    session.pop(_CLAIM_KEY, None)
    try:
        proof = open_admin_recovery_link(token)
    except SQLAlchemyError as exc:
        logger.error(
            "Administratörens återställningslänk kunde inte kontrolleras (%s)", type(exc).__name__
        )
        proof = None
    if proof is not None:
        session[_CLAIM_KEY] = proof
        session.pop(CSRF_SESSION_KEY, None)
        ensure_csrf_token()
    return redirect(url_for("admin.admin_reset_password"), code=303)


@blueprint.route("/login_admin/aterstallning/valj-losenord", methods=["GET", "POST"])
def admin_reset_password() -> ResponseReturnValue:
    proof = session.get(_CLAIM_KEY)
    try:
        if not isinstance(proof, str) or not admin_recovery_claim_is_active(proof):
            session.pop(_CLAIM_KEY, None)
            return render_template("admin_reset_password.html", error=_INVALID_LINK), 400
        if request.method != "POST":
            return render_template("admin_reset_password.html", available=True)

        password = request.form.get("password", "")
        if password != request.form.get("confirm_password", ""):
            return render_template(
                "admin_reset_password.html", available=True, error="Lösenorden måste vara lika."
            ), 400
        try:
            reset = redeem_admin_password_recovery(proof, password)
        except ValueError as exc:
            return render_template("admin_reset_password.html", available=True, error=str(exc)), 400
        if not reset:
            session.pop(_CLAIM_KEY, None)
            return render_template("admin_reset_password.html", error=_INVALID_LINK), 400
    except SQLAlchemyError as exc:
        logger.error("Administratörslösenordet kunde inte återställas (%s)", type(exc).__name__)
        return render_template(
            "admin_reset_password.html", error="Återställningen är tillfälligt otillgänglig."
        ), 503

    session.clear()
    flash("Administratörslösenordet har återställts. Logga in med det nya lösenordet.", "success")
    return redirect(url_for("admin.login_admin"), code=303)


@blueprint.post("/admin/administratorer/<int:account_id>/aterstallning")
def admin_request_password_reset(account_id: int) -> ResponseReturnValue:
    issuer = require_admin_actor()
    reference = list_reference(ADMINISTRATOR_LIST_SCOPE) or None
    destination = url_for(
        "admin.admin_administrator_detail", account_id=account_id, lista=reference,
    )
    if request.form.get("bekrafta") != "ja":
        flash("Bekräfta att en återställningslänk ska skickas.", "error")
        return redirect(destination, code=303)

    try:
        status = request_admin_password_recovery(account_id, issuer)
    except AdminRecoveryUnavailable as exc:
        flash(str(exc), "error")
    except SQLAlchemyError as exc:
        logger.error(
            "Administratörens återställningsbegäran kunde inte sparas (%s)", type(exc).__name__
        )
        flash("Återställningsbegäran kunde inte sparas.", "error")
    else:
        if status == "accepterat_av_smtp":
            flash("E-postservern har accepterat återställningsmejlet.", "success")
        elif status == "avstangt":
            flash("Återställningen registrerades. E-postutskick är avstängda i miljön.", "error")
        else:
            flash(
                "Återställningen registrerades, men e-postutskicket kunde inte slutföras.", "error"
            )
    return redirect(destination, code=303)


# Copyright (c) Liam Suorsa and Mika Suorsa
