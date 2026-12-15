from __future__ import annotations

import os
from urllib.parse import urlsplit

from flask import abort, flash, redirect, render_template, request, url_for
from sqlalchemy import func, select

from config_loader import is_dev_mode
from functions.admin import log_admin_action
from functions.database import admin_accounts_table, admin_audit_log_table, get_engine
from functions.emails import service as email
from functions.requests import register_public_submission

from .core import clear_admin_session, current_admin, start_session, workspace
from .identity import (
    RECOVERY_VALIDITY_MINUTES, AdminConflict, authenticate, complete_recovery,
    create_administrator, issue_recovery,
    update_administrator,
)


def login():
    if request.method == "GET":
        return render_template("admin_login.html")
    if not register_public_submission(f"adminlogin:{request.remote_addr}"):
        return render_template("admin_login.html", error="För många försök. Vänta och försök igen."), 429
    identity = authenticate(request.form.get("username", "").strip(), request.form.get("password", ""))
    if identity is None:
        return render_template("admin_login.html", error="Ogiltiga inloggningsuppgifter."), 401
    start_session(identity)
    return redirect(url_for("admin"), code=303)


@workspace.post("/admin/logga-ut")
def logout():
    clear_admin_session()
    return redirect(url_for("home"), code=303)


@workspace.get("/admin/administratorer")
def administrators():
    page = max(1, min(10_000, request.args.get("sida", default=1, type=int)))
    accounts = admin_accounts_table.c
    columns = (accounts.id, accounts.username, accounts.display_name, accounts.active,
               accounts.created_at, accounts.last_used_at)
    with get_engine().connect() as conn:
        count = conn.scalar(select(func.count()).select_from(admin_accounts_table))
        rows = conn.execute(select(*columns).order_by(accounts.username_key, accounts.id)
                            .offset((page - 1) * 25).limit(25)).mappings().all()
    return render_template("admin_work_admins.html", rows=rows, page=page, count=count or 0)


def _profile() -> dict[str, str]:
    return {field: request.form.get(field, "").strip()
            for field in ("username", "display_name", "email")}


@workspace.route("/admin/administratorer/ny", methods=["GET", "POST"])
def create():
    if request.method == "POST":
        profile = _profile()
        try:
            account_id = create_administrator(
                current_admin(), profile["username"], profile["display_name"], profile["email"],
                request.form.get("password", ""), request.form.get("confirm", ""),
            )
        except ValueError as exc:
            return render_template(
                "admin_work_admin_create.html", profile=profile, error=str(exc),
            ), 409 if isinstance(exc, AdminConflict) else 400
        flash("Administratörskontot skapades.", "success")
        return redirect(url_for("admin_work.administrator_detail", account_id=account_id), code=303)
    return render_template("admin_work_admin_create.html", profile={})


@workspace.route("/admin/administratorer/<int:account_id>", methods=["GET", "POST"])
def administrator_detail(account_id: int):
    a = admin_accounts_table.c
    audit = admin_audit_log_table.c
    with get_engine().connect() as conn:
        target = conn.execute(select(
            a.id, a.username, a.display_name, a.recovery_email, a.active, a.version,
            a.created_at, a.last_used_at,
        ).where(a.id == account_id)).mappings().first()
        events = conn.execute(select(audit.admin, audit.action, audit.result, audit.created_at)
                              .where(audit.object_type == "administratör", audit.object_id == account_id)
                              .order_by(audit.id.desc()).limit(12)).mappings().all()
    if target is None:
        abort(404)
    profile = {
        "username": target["username"], "display_name": target["display_name"],
        "email": target["recovery_email"] or "",
    }
    if request.method == "POST":
        action = request.form.get("action", "")
        version = request.form.get("version", type=int)
        if action == "profil":
            profile = _profile()
        try:
            if version is None or version != target["version"]:
                raise AdminConflict("Kontot har ändrats. Läs in sidan igen.")
            if action != "profil" and request.form.get("confirm") != "ja":
                raise ValueError("Bekräfta åtgärden.")
            if action == "aterstall":
                sent = _send_recovery(target["username"], account_id, version)
                if not sent:
                    raise ValueError(
                        "Återställningen kunde inte skickas. Kontrollera återställningsadressen, "
                        "att kontot är aktivt och tidpunkten för senaste försöket."
                    )
                flash("E-postservern accepterade återställningsmejlet.", "success")
            else:
                update_administrator(
                    current_admin(), account_id, version, action=action,
                    username=profile["username"], display_name=profile["display_name"],
                    email=profile["email"],
                )
                flash("Administratörskontot uppdaterades.", "success")
        except ValueError as exc:
            return render_template(
                "admin_work_admin_detail.html", account=target, profile=profile, events=events,
                error=str(exc),
            ), 409 if isinstance(exc, AdminConflict) else 400
        return redirect(url_for("admin_work.administrator_detail", account_id=account_id), code=303)
    return render_template("admin_work_admin_detail.html", account=target, profile=profile, events=events)


def _recovery_base() -> str:
    if is_dev_mode():
        return email.build_app_url("/").rstrip("/")
    base = os.getenv("ADMIN_RECOVERY_ORIGIN", "https://utbildningsintyg.se").rstrip("/")
    parts = urlsplit(base)
    local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        not parts.hostname or parts.path or parts.username or parts.password or parts.query
        or parts.fragment or (parts.scheme != "https" and not (parts.scheme == "http" and local))
    ):
        raise ValueError("Återställningens webbaddress är felkonfigurerad.")
    return base


def _send_recovery(
    username: str, expected_id: int | None = None, expected_version: int | None = None,
) -> bool:
    if not username or len(username.casefold()) > 120 or email.should_disable_email_sending():
        return False
    try:
        base = _recovery_base()
    except ValueError:
        return False
    issued = issue_recovery(username, expected_id=expected_id, expected_version=expected_version)
    if issued is None:
        return False
    recipient, token, account_id = issued
    destination = base + url_for("admin_work.reset") + "#" + token
    try:
        accepted = email.send_password_reset_email(
            recipient, destination, validity_minutes=RECOVERY_VALIDITY_MINUTES,
        )
    except email.EmailDeliveryError as exc:
        outcome = "okänt" if exc.code == "smtp_osakert" else "misslyckat"
    except (RuntimeError, ValueError, OSError):
        outcome = "okänt"
    else:
        outcome = "smtp-accepterat" if accepted else "avstängt"
    log_admin_action(
        "Återställning", "begärde återställningsmejl för administratör", "",
        object_type="administratör", object_id=account_id, result=outcome,
    )
    return outcome == "smtp-accepterat"


@workspace.route("/admin/aterstallning", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        if register_public_submission(f"adminreset:{request.remote_addr}"):
            _send_recovery(request.form.get("username", "").strip())
        flash("Om kontot har en återställningsadress skickas en länk dit.", "success")
        return redirect(url_for("admin_work.recover"), code=303)
    return render_template("admin_work_recover.html")


@workspace.route("/admin/nytt-losenord", methods=["GET", "POST"])
def reset():
    if request.method == "POST":
        token = request.form.get("token", "")
        try:
            finished = complete_recovery(
                token, request.form.get("password", ""), request.form.get("confirm", ""),
            )
        except ValueError as exc:
            # Länken finns kvar i webbläsarens fragment. Visa aldrig dess värde från servern.
            return render_template("admin_work_reset.html", error=str(exc)), 400
        if not finished:
            return render_template(
                "admin_work_reset.html", error="Länken är ogiltig eller har redan använts.",
            ), 400
        clear_admin_session()
        flash("Lösenordet är ändrat. Logga in med det nya lösenordet.", "success")
        return redirect(url_for("login_admin"), code=303)
    return render_template("admin_work_reset.html")


# Copyright (c) Liam Suorsa and Mika Suorsa
