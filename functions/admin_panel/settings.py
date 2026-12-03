from flask import flash, redirect, render_template, request, url_for
from sqlalchemy import insert, update
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.business_settings import get_support_email
from functions.database import business_settings_table, get_engine
from functions.private_accounts import normalize_private_email

from .http import _require_admin, blueprint


@blueprint.route("/admin/installningar", methods=["GET", "POST"])
def admin_settings():
    if request.method != "POST":
        return render_template("admin_settings.html", address=get_support_email())
    try:
        address = normalize_private_email(request.form.get("support_email", ""))
        if len(address) > 254:
            raise ValueError("Ange en giltig e-postadress med högst 254 tecken.")
    except ValueError:
        return render_template(
            "admin_settings.html", address=get_support_email(), error="Ange en giltig e-postadress."
        ), 400
    settings = business_settings_table
    try:
        with get_engine().begin() as conn:
            changed = conn.execute(
                update(settings).where(settings.c.name == "support_email").values(value=address)
            )
            if changed.rowcount == 0:
                conn.execute(insert(settings).values(name="support_email", value=address))
            log_admin_action(
                _require_admin(),
                "uppdaterade verksamhetsinställning",
                "installning=support-email",
                conn=conn,
            )
    except IntegrityError:
        return render_template(
            "admin_settings.html",
            address=get_support_email(),
            error="Inställningen ändrades samtidigt. Läs in sidan igen.",
        ), 409
    flash("Supportadressen sparades.", "success")
    return redirect(url_for("admin.admin_settings"), code=303)


# Copyright (c) Liam Suorsa and Mika Suorsa
